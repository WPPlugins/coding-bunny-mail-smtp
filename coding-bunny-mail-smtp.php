<?php

/**
* Plugin Name: CodingBunny Mail SMTP
* Description: Configure an SMTP server to send emails from your WordPress site. Simple, lightweight, and easy to set up.
* Version: 1.0.6
* Requires at least: 6.0
* Requires PHP: 8.0
* Author: CodingBunny
* License: GPLv2 or later
* License URI: https://www.gnu.org/licenses/gpl-2.0.html
* Text Domain: coding-bunny-mail-smtp
*/

if (!defined('ABSPATH')) {
	exit;
}

define('CODINGBUNNY_MAIL_SMTP_SLUG', 'coding-bunny-mail-smtp');
define('CODINGBUNNY_MAIL_SMTP_GROUP', 'codingbunny_mail_smtp_group');
define('CODINGBUNNY_MAIL_SMTP_LOG_GROUP', 'codingbunny_mail_smtp_log_group');
define('CODINGBUNNY_MAIL_SMTP_VERSION', '1.0.6');
define('CODINGBUNNY_MAIL_SMTP_LOG_OPTION', 'codingbunny_mail_smtp_log');
define('CODINGBUNNY_MAIL_SMTP_LOG_MAX', 100);
define('CODINGBUNNY_MAIL_SMTP_CRON_HOOK', 'codingbunny_mail_smtp_prune_log');

class CodingBunny_Mail_SMTP {

	private const NOTICE_TRANSIENT = 'cbsmtp_admin_notice';

	private $mail_error = '';

	private $constant_map = [
		'enabled'    => 'CODINGBUNNY_MAIL_SMTP_ENABLED',
		'host'       => 'CODINGBUNNY_MAIL_SMTP_HOST',
		'port'       => 'CODINGBUNNY_MAIL_SMTP_PORT',
		'encryption' => 'CODINGBUNNY_MAIL_SMTP_ENCRYPTION',
		'auth'       => 'CODINGBUNNY_MAIL_SMTP_AUTH',
		'username'   => 'CODINGBUNNY_MAIL_SMTP_USERNAME',
		'password'   => 'CODINGBUNNY_MAIL_SMTP_PASSWORD',
		'from_email' => 'CODINGBUNNY_MAIL_SMTP_FROM_EMAIL',
		'from_name'  => 'CODINGBUNNY_MAIL_SMTP_FROM_NAME',
	];

	private $defaults = [
		'enabled'    => 0,
		'host'       => '',
		'port'       => 587,
		'encryption' => 'tls',
		'auth'       => 1,
		'username'   => '',
		'password'   => '',
		'from_email' => '',
		'from_name'  => '',
	];

	public function __construct() {
		add_action('admin_menu', [$this, 'add_admin_menu']);
		add_action('admin_init', [$this, 'register_settings']);
		add_action('admin_init', [$this, 'maybe_schedule_prune']);
		add_action('phpmailer_init', [$this, 'configure_smtp']);
		add_action('admin_enqueue_scripts', [$this, 'enqueue_admin_assets']);
		add_action('admin_post_codingbunny_test_email', [$this, 'handle_test_email']);
		add_action('admin_post_codingbunny_clear_log', [$this, 'handle_clear_log']);
		add_action('admin_notices', [$this, 'display_admin_notices']);
		add_action('wp_mail_failed', [$this, 'capture_mail_error']);
		add_action(CODINGBUNNY_MAIL_SMTP_CRON_HOOK, [$this, 'prune_log']);
	}

	private function encrypt($plain) {
		$plain = (string) $plain;
		if ($plain === '') return '';

		if (!function_exists('openssl_encrypt') || !function_exists('random_bytes')) return false;

		try {
			$iv = random_bytes(16);
		} catch (Throwable $e) {
			return false;
		}

		$key = hash('sha256', wp_salt('auth') . home_url(), true);

		$ct = openssl_encrypt($plain, 'AES-256-CBC', $key, OPENSSL_RAW_DATA, $iv);

		if ($ct === false) return false;

		return base64_encode($iv . $ct);
	}

	private function decrypt($stored) {
		$stored = (string) $stored;
		if ($stored === '') return '';

		if (!function_exists('openssl_decrypt')) return '';

		$raw = base64_decode($stored, true);
		if ($raw === false || strlen($raw) < 17) return '';

		$iv = substr($raw, 0, 16);
		$ct = substr($raw, 16);

		$key = hash('sha256', wp_salt('auth') . home_url(), true);

		$plain = openssl_decrypt($ct, 'AES-256-CBC', $key, OPENSSL_RAW_DATA, $iv);

		if ($plain !== false) {
			return $plain;
		}

		$legacy_key = hash('sha256', wp_salt('auth'), true);

		$plain = openssl_decrypt($ct, 'AES-256-CBC', $legacy_key, OPENSSL_RAW_DATA, $iv);

		return ($plain !== false) ? $plain : '';
	}

	private function is_placeholder_password($password) {
		return (bool) preg_match('/^\x{2022}+$/u', (string) $password);
	}

	private function is_constant($key) {
		return isset($this->constant_map[$key]) && defined($this->constant_map[$key]);
	}

	private function get_setting($key) {
		if ($this->is_constant($key)) {
			return $this->normalize_setting($key, constant($this->constant_map[$key]));
		}

		$value = get_option('codingbunny_mail_smtp_' . $key, $this->defaults[$key]);

		if ($key === 'password') {
			$plain = $this->decrypt((string) $value);
			return $this->is_placeholder_password($plain) ? '' : $plain;
		}

		return $this->normalize_setting($key, $value);
	}

	private function normalize_setting($key, $value) {
		switch ($key) {
			case 'enabled':
			case 'auth':
				return filter_var($value, FILTER_VALIDATE_BOOLEAN) ? 1 : 0;
			case 'port':
				return $this->sanitize_port($value);
			case 'encryption':
				return $this->sanitize_encryption($value);
			case 'from_email':
				return sanitize_email((string) $value);
			case 'password':
				return (string) $value;
			default:
				return sanitize_text_field((string) $value);
		}
	}

	public function sanitize_toggle($value) {
		return empty($value) ? 0 : 1;
	}

	public function sanitize_port($value) {
		$port = absint($value);
		return ($port >= 1 && $port <= 65535) ? $port : 587;
	}

	public function sanitize_encryption($value) {
		$value = strtolower(sanitize_text_field((string) $value));
		return in_array($value, ['none', 'tls', 'ssl'], true) ? $value : 'tls';
	}

	public function sanitize_log_retention($value) {
		$days = absint($value);
		if ($days < 1) return 30;
		return min(365, $days);
	}

	public function sanitize_password($new) {
		$new = trim((string) $new);
		if ($new === '' || $this->is_placeholder_password($new)) {
			return (string) get_option('codingbunny_mail_smtp_password', '');
		}
		$encrypted = $this->encrypt($new);
		if ($encrypted !== false && $encrypted !== '') {
			return $encrypted;
		}
		return (string) get_option('codingbunny_mail_smtp_password', '');
	}

	private function get_password_status() {
		if ($this->is_constant('password')) return 'constant';

		$stored = (string) get_option('codingbunny_mail_smtp_password', '');
		if ($stored === '') return 'none';

		$decrypted = $this->decrypt($stored);
		if ($decrypted !== '' && !$this->is_placeholder_password($decrypted)) return 'set';

		return 'corrupt';
	}

	private function asset_version($relative_path) {
		$file = plugin_dir_path(__FILE__) . $relative_path;
		return file_exists($file) ? (string) filemtime($file) : CODINGBUNNY_MAIL_SMTP_VERSION;
	}

	public function enqueue_admin_assets($hook_suffix) {
		if ($hook_suffix !== 'settings_page_' . CODINGBUNNY_MAIL_SMTP_SLUG) return;

		$css_rel_path = 'assets/css/cbsmtp-styles.css';
		$js_rel_path  = 'assets/js/cbsmtp-admin.js';

		wp_enqueue_style('cbsmtp-styles', plugin_dir_url(__FILE__) . $css_rel_path, [], $this->asset_version($css_rel_path));

		wp_enqueue_script(
			'cbsmtp-admin',
			plugin_dir_url(__FILE__) . $js_rel_path,
			[],
			$this->asset_version($js_rel_path),
			[
				'in_footer' => true,
				'strategy'  => 'defer',
			]
		);
	}

	public function add_admin_menu() {
		add_options_page(
			__('CodingBunny Mail SMTP Settings', 'coding-bunny-mail-smtp'),
			__('Mail SMTP', 'coding-bunny-mail-smtp'),
			'manage_options',
			CODINGBUNNY_MAIL_SMTP_SLUG,
			[$this, 'settings_page']
		);
	}

	public function register_settings() {
		$fields = [
			'enabled'    => [$this, 'sanitize_toggle'],
			'host'       => 'sanitize_text_field',
			'port'       => [$this, 'sanitize_port'],
			'encryption' => [$this, 'sanitize_encryption'],
			'auth'       => [$this, 'sanitize_toggle'],
			'username'   => 'sanitize_text_field',
			'from_email' => 'sanitize_email',
			'from_name'  => 'sanitize_text_field',
			'password'   => [$this, 'sanitize_password'],
		];

		foreach ($fields as $key => $callback) {
			$option = 'codingbunny_mail_smtp_' . $key;

			register_setting(
				CODINGBUNNY_MAIL_SMTP_GROUP,
				$option,
				[
					'sanitize_callback' => function ($value) use ($key, $option, $callback) {
						if ($this->is_constant($key)) {
							return get_option($option, $this->defaults[$key]);
						}
						return call_user_func($callback, $value);
					},
					'default'           => $this->defaults[$key],
				]
			);
		}

		register_setting(
			CODINGBUNNY_MAIL_SMTP_LOG_GROUP,
			'codingbunny_mail_smtp_log_enabled',
			[
				'sanitize_callback' => [$this, 'sanitize_toggle'],
				'default'           => 1,
			]
		);

		register_setting(
			CODINGBUNNY_MAIL_SMTP_LOG_GROUP,
			'codingbunny_mail_smtp_log_retention',
			[
				'sanitize_callback' => [$this, 'sanitize_log_retention'],
				'default'           => 30,
			]
		);
	}

	private function set_notice($status, $message) {
		set_transient(self::NOTICE_TRANSIENT, ['status' => $status, 'message' => $message], 30);
	}

	private function redirect_to_settings($tab = '') {
		$url = admin_url('options-general.php?page=' . CODINGBUNNY_MAIL_SMTP_SLUG);
		if ('' !== $tab) {
			$url = add_query_arg('tab', $tab, $url);
		}
		wp_safe_redirect($url);
		exit;
	}

	public function handle_test_email() {
		if (!current_user_can('manage_options')) {
			wp_die(esc_html__('You do not have sufficient permissions to access this page.', 'coding-bunny-mail-smtp'));
		}

		check_admin_referer('codingbunny_test_action', 'codingbunny_test_nonce');

		$to = sanitize_email(wp_unslash($_POST['test_email'] ?? ''));

		if (!is_email($to)) {
			$this->set_notice('error', __('Invalid email address.', 'coding-bunny-mail-smtp'));
			$this->redirect_to_settings('test');
		}

		if (isset($_POST['codingbunny_save_test'])) {
			update_option('codingbunny_mail_smtp_test', $to);
			$this->set_notice('success', __('Test email address saved.', 'coding-bunny-mail-smtp'));
			$this->redirect_to_settings('test');
		}

		$this->mail_error = '';
		$result = wp_mail($to, __('SMTP Test Email', 'coding-bunny-mail-smtp'), __('This is a test email from CodingBunny Mail SMTP plugin!', 'coding-bunny-mail-smtp'));

		if ($result) {
			update_option('codingbunny_mail_smtp_test', $to);
			$this->set_notice('success', __('Test email sent successfully!', 'coding-bunny-mail-smtp'));
		} else {
			$error_msg = $this->mail_error ? ' ' . $this->mail_error : '';
			$this->set_notice('error', __('Failed to send test email.', 'coding-bunny-mail-smtp') . $error_msg);
		}

		$this->redirect_to_settings('test');
	}

	public function handle_clear_log() {
		if (!current_user_can('manage_options')) {
			wp_die(esc_html__('You do not have sufficient permissions to access this page.', 'coding-bunny-mail-smtp'));
		}

		check_admin_referer('codingbunny_clear_log_action', 'codingbunny_clear_log_nonce');

		delete_option(CODINGBUNNY_MAIL_SMTP_LOG_OPTION);
		$this->set_notice('success', __('Failed emails log cleared.', 'coding-bunny-mail-smtp'));
		$this->redirect_to_settings('log');
	}

	public function capture_mail_error($wp_error) {
		if (!is_wp_error($wp_error)) return;

		$this->mail_error = $wp_error->get_error_message();

		if (!(int) get_option('codingbunny_mail_smtp_log_enabled', 1)) return;

		$data = $wp_error->get_error_data();
		$data = is_array($data) ? $data : [];

		$this->add_log_entry([
			'time'    => time(),
			'to'      => $this->extract_recipients($data['to'] ?? ''),
			'subject' => $this->truncate(sanitize_text_field((string) ($data['subject'] ?? '')), 200),
			'error'   => $this->truncate(sanitize_text_field($this->mail_error), 500),
		]);
	}

	private function extract_recipients($to) {
		$list = is_array($to) ? $to : explode(',', (string) $to);
		$emails = [];

		foreach ($list as $item) {
			$item = trim((string) $item);
			if (preg_match('/<([^>]+)>/', $item, $matches)) {
				$item = $matches[1];
			}
			$email = sanitize_email($item);
			if ($email !== '') {
				$emails[] = $email;
			}
		}

		return implode(', ', array_unique($emails));
	}

	private function truncate($text, $length) {
		$text = (string) $text;
		return function_exists('mb_substr') ? mb_substr($text, 0, $length) : substr($text, 0, $length);
	}

	private function get_log_retention() {
		return $this->sanitize_log_retention(get_option('codingbunny_mail_smtp_log_retention', 30));
	}

	private function filter_log(array $log) {
		$cutoff = time() - ($this->get_log_retention() * DAY_IN_SECONDS);

		$log = array_filter($log, function ($entry) use ($cutoff) {
			return is_array($entry) && isset($entry['time']) && (int) $entry['time'] >= $cutoff;
		});

		return array_slice(array_values($log), 0, CODINGBUNNY_MAIL_SMTP_LOG_MAX);
	}

	private function store_log(array $log) {
		if (empty($log)) {
			delete_option(CODINGBUNNY_MAIL_SMTP_LOG_OPTION);
			return;
		}
		update_option(CODINGBUNNY_MAIL_SMTP_LOG_OPTION, $log, false);
	}

	private function get_stored_log() {
		$stored = get_option(CODINGBUNNY_MAIL_SMTP_LOG_OPTION, []);
		return is_array($stored) ? $stored : [];
	}

	private function get_log() {
		return $this->filter_log($this->get_stored_log());
	}

	private function add_log_entry(array $entry) {
		$log = $this->get_log();
		array_unshift($log, $entry);
		$this->store_log($this->filter_log($log));
	}

	public function prune_log() {
		$stored = $this->get_stored_log();
		$pruned = $this->filter_log($stored);

		if ($pruned !== $stored) {
			$this->store_log($pruned);
		}
	}

	public function maybe_schedule_prune() {
		if (!wp_next_scheduled(CODINGBUNNY_MAIL_SMTP_CRON_HOOK)) {
			wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', CODINGBUNNY_MAIL_SMTP_CRON_HOOK);
		}
	}

	public function display_admin_notices() {
		$screen = get_current_screen();
		if (!$screen || $screen->id !== 'settings_page_' . CODINGBUNNY_MAIL_SMTP_SLUG) return;

		$result = get_transient(self::NOTICE_TRANSIENT);
		if (!is_array($result)) return;

		$class = ($result['status'] ?? '') === 'success' ? 'notice-success' : 'notice-error';
		printf(
			'<div class="notice %1$s is-dismissible"><p>%2$s</p></div>',
			esc_attr($class),
			esc_html($result['message'] ?? '')
		);
		delete_transient(self::NOTICE_TRANSIENT);
	}

	private function render_constant_note($key) {
		if (!$this->is_constant($key)) return;

		printf(
			'<p class="description cbsmtp-constant-note">%s</p>',
			wp_kses(
				sprintf(
					/* translators: %s = PHP constant name */
					__('Defined in wp-config.php via %s.', 'coding-bunny-mail-smtp'),
					'<code>' . esc_html($this->constant_map[$key]) . '</code>'
				),
				['code' => []]
			)
		);
	}

	public function settings_page() {
		if (!current_user_can('manage_options')) return;

		$host             = $this->get_setting('host');
		$port             = $this->get_setting('port');
		$encryption       = $this->get_setting('encryption');
		$username         = $this->get_setting('username');
		$from_email       = $this->get_setting('from_email');
		$from_name        = $this->get_setting('from_name');
		$enabled          = $this->get_setting('enabled');
		$auth             = $this->get_setting('auth');
		$test_email_value = get_option('codingbunny_mail_smtp_test', get_option('admin_email'));
		$log_enabled      = (int) get_option('codingbunny_mail_smtp_log_enabled', 1);
		$log_retention    = $this->get_log_retention();
		$log              = $this->get_log();
		$date_format      = get_option('date_format') . ' ' . get_option('time_format');

		$logo_rel  = 'assets/images/logo.svg';
		$logo_path = plugin_dir_path(__FILE__) . $logo_rel;
		$logo_url  = file_exists($logo_path) ? plugin_dir_url(__FILE__) . $logo_rel : '';

		$pwd_status = $this->get_password_status();

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$current_tab = isset($_GET['tab']) ? sanitize_key(wp_unslash($_GET['tab'])) : 'settings';
		if (!in_array($current_tab, ['settings', 'test', 'log'], true)) {
			$current_tab = 'settings';
		}

		$sponsor_url      = (string) apply_filters('codingbunny_mail_smtp_sponsor_url', 'https://github.com/sponsors/CodingBunnyDev');
		$encryption_label = ['none' => __('None', 'coding-bunny-mail-smtp'), 'tls' => 'TLS', 'ssl' => 'SSL'];
		$log_count        = count($log);
		$tabs             = [
			'settings' => ['label' => __('SMTP Settings', 'coding-bunny-mail-smtp'), 'icon' => 'dashicons-admin-settings'],
			'test'     => ['label' => __('Test Email', 'coding-bunny-mail-smtp'), 'icon' => 'dashicons-email-alt'],
			'log'      => ['label' => __('Failed Emails Log', 'coding-bunny-mail-smtp'), 'icon' => 'dashicons-list-view'],
		];

		?>
		<div class="wrap cbsmtp-dashboard">
			<h1 class="screen-reader-text"><?php echo esc_html__('CodingBunny Mail SMTP', 'coding-bunny-mail-smtp'); ?></h1>
			<div class="cbsmtp-header">
				<div class="cbsmtp-header-left">
					<?php if ($logo_url) : ?>
						<img src="<?php echo esc_url($logo_url); ?>" alt="<?php echo esc_attr__('CodingBunny logo', 'coding-bunny-mail-smtp'); ?>" class="cbsmtp-logo" />
					<?php else : ?>
						<div class="cbsmtp-logo-fallback"><?php echo esc_html__('CodingBunny', 'coding-bunny-mail-smtp'); ?></div>
					<?php endif; ?>
					<div class="cbsmtp-title">
						<p>
							<?php esc_html_e('CodingBunny Mail SMTP', 'coding-bunny-mail-smtp'); ?>
							<span class="cbsmtp-version">v<?php echo esc_html(CODINGBUNNY_MAIL_SMTP_VERSION); ?></span>
						</p>
					</div>
				</div>
				<?php if ('' !== $sponsor_url) : ?>
					<div class="cbsmtp-header-right">
						<a class="cbsmtp-sponsor-link" href="<?php echo esc_url($sponsor_url); ?>" target="_blank" rel="noopener">
							<span class="dashicons dashicons-heart" aria-hidden="true"></span>
							<?php esc_html_e('Love this plugin? Support the development', 'coding-bunny-mail-smtp'); ?>
						</a>
					</div>
				<?php endif; ?>
			</div>

			<div class="cbsmtp-layout">
				<nav class="cbsmtp-sidebar" aria-label="<?php echo esc_attr__('Plugin sections', 'coding-bunny-mail-smtp'); ?>">
					<div class="cbsmtp-info-panel" aria-label="<?php echo esc_attr__('SMTP status', 'coding-bunny-mail-smtp'); ?>">
						<ul class="cbsmtp-info-list">
							<li class="cbsmtp-info-row">
								<span class="dashicons dashicons-email" aria-hidden="true"></span>
								<span class="cbsmtp-info-content">
									<span class="cbsmtp-info-label"><?php echo esc_html__('SMTP:', 'coding-bunny-mail-smtp'); ?></span>
									<?php if ($enabled) : ?>
										<span class="cbsmtp-info-value"><?php echo esc_html__('Enabled', 'coding-bunny-mail-smtp'); ?></span>
									<?php else : ?>
										<span class="cbsmtp-info-value cbsmtp-info-value--off"><?php echo esc_html__('Disabled (PHP mail)', 'coding-bunny-mail-smtp'); ?></span>
									<?php endif; ?>
								</span>
							</li>
							<li class="cbsmtp-info-row">
								<span class="dashicons dashicons-networking" aria-hidden="true"></span>
								<span class="cbsmtp-info-content">
									<span class="cbsmtp-info-label"><?php echo esc_html__('Server:', 'coding-bunny-mail-smtp'); ?></span>
									<?php if ('' !== trim((string) $host)) : ?>
										<span class="cbsmtp-info-value"><?php echo esc_html(trim((string) $host) . ':' . $port); ?></span>
									<?php else : ?>
										<span class="cbsmtp-info-value cbsmtp-info-value--off"><?php echo esc_html__('Not configured', 'coding-bunny-mail-smtp'); ?></span>
									<?php endif; ?>
								</span>
							</li>
							<li class="cbsmtp-info-row">
								<span class="dashicons dashicons-lock" aria-hidden="true"></span>
								<span class="cbsmtp-info-content">
									<span class="cbsmtp-info-label"><?php echo esc_html__('Encryption:', 'coding-bunny-mail-smtp'); ?></span>
									<span class="cbsmtp-info-value<?php echo ('none' === $encryption) ? ' cbsmtp-info-value--off' : ''; ?>"><?php echo esc_html($encryption_label[$encryption] ?? strtoupper((string) $encryption)); ?></span>
								</span>
							</li>
							<li class="cbsmtp-info-row">
								<span class="dashicons dashicons-admin-users" aria-hidden="true"></span>
								<span class="cbsmtp-info-content">
									<span class="cbsmtp-info-label"><?php echo esc_html__('From:', 'coding-bunny-mail-smtp'); ?></span>
									<span class="cbsmtp-info-value"><?php echo esc_html('' !== (string) $from_email ? $from_email : get_option('admin_email')); ?></span>
								</span>
							</li>
						</ul>
					</div>

					<?php foreach ($tabs as $slug => $tab) : ?>
						<?php $is_active = ($current_tab === $slug); ?>
						<a class="cbsmtp-sidebar-item<?php echo $is_active ? ' cbsmtp-sidebar-item--active' : ''; ?>"
							href="<?php echo esc_url(add_query_arg('tab', $slug, admin_url('options-general.php?page=' . CODINGBUNNY_MAIL_SMTP_SLUG))); ?>"
							aria-current="<?php echo $is_active ? 'page' : 'false'; ?>">
							<span class="dashicons <?php echo esc_attr($tab['icon']); ?>" aria-hidden="true"></span>
							<span class="cbsmtp-sidebar-label"><?php echo esc_html($tab['label']); ?></span>
							<?php if ('log' === $slug && $log_count > 0) : ?>
								<span class="cbsmtp-tab-count" aria-label="<?php echo esc_attr(sprintf(/* translators: %d = number of failed emails */ _n('%d failed email', '%d failed emails', $log_count, 'coding-bunny-mail-smtp'), $log_count)); ?>"><?php echo esc_html(number_format_i18n($log_count)); ?></span>
							<?php endif; ?>
						</a>
					<?php endforeach; ?>
				</nav>

				<div class="cbsmtp-main">
					<?php if ('settings' === $current_tab) : ?>
			<div class="cbsmtp-section">
				<h3 class="cbsmtp-section-title"><?php echo esc_html__('Settings', 'coding-bunny-mail-smtp'); ?></h3>
				<p><?php echo esc_html__('Configure SMTP as your primary sending method. If disabled, WordPress will use its default PHP mail.', 'coding-bunny-mail-smtp'); ?></p>
				<form method="post" action="options.php" aria-label="<?php echo esc_attr__('CodingBunny Mail SMTP settings form', 'coding-bunny-mail-smtp'); ?>">
					<?php settings_fields(CODINGBUNNY_MAIL_SMTP_GROUP); ?>
					<table class="form-table">
						<tr>
							<th><label for="codingbunny_mail_smtp_enabled"><?php echo esc_html__('Enable SMTP', 'coding-bunny-mail-smtp'); ?></label></th>
							<td>
								<input type="hidden" name="codingbunny_mail_smtp_enabled" value="0" />
								<label class="cbsmtp-toggle-label" for="codingbunny_mail_smtp_enabled">
									<input type="checkbox" class="cbsmtp-toggle" id="codingbunny_mail_smtp_enabled" name="codingbunny_mail_smtp_enabled" value="1" <?php checked($enabled, 1); ?> <?php disabled($this->is_constant('enabled')); ?> aria-checked="<?php echo $enabled ? 'true' : 'false'; ?>" aria-label="<?php echo esc_attr__('Enable SMTP', 'coding-bunny-mail-smtp'); ?>" />
									<span class="cbsmtp-slider" aria-hidden="true"></span>
									<span class="cbsmtp-toggle-text"><?php echo esc_html__('Use SMTP for sending emails.', 'coding-bunny-mail-smtp'); ?></span>
								</label>
								<?php $this->render_constant_note('enabled'); ?>
							</td>
						</tr>
						<tr>
							<th><label for="codingbunny_mail_smtp_host"><?php echo esc_html__('SMTP Host', 'coding-bunny-mail-smtp'); ?></label></th>
							<td>
								<input type="text" id="codingbunny_mail_smtp_host" name="codingbunny_mail_smtp_host" value="<?php echo esc_attr($host); ?>" class="regular-text" placeholder="smtp.example.com" <?php disabled($this->is_constant('host')); ?> aria-label="<?php echo esc_attr__('SMTP Host', 'coding-bunny-mail-smtp'); ?>">
								<?php $this->render_constant_note('host'); ?>
							</td>
						</tr>
						<tr>
							<th><label for="codingbunny_mail_smtp_port"><?php echo esc_html__('SMTP Port', 'coding-bunny-mail-smtp'); ?></label></th>
							<td>
								<input type="number" id="codingbunny_mail_smtp_port" name="codingbunny_mail_smtp_port" value="<?php echo esc_attr($port); ?>" class="small-text" min="1" max="65535" placeholder="587" <?php disabled($this->is_constant('port')); ?> aria-describedby="cbsmtp-port-description" aria-label="<?php echo esc_attr__('SMTP Port', 'coding-bunny-mail-smtp'); ?>">
								<p class="description" id="cbsmtp-port-description"><?php echo esc_html__('Common ports: 587 (TLS), 465 (SSL), 25 (None). The port is suggested automatically when you change the encryption.', 'coding-bunny-mail-smtp'); ?></p>
								<?php $this->render_constant_note('port'); ?>
							</td>
						</tr>
						<tr>
							<th><label for="codingbunny_mail_smtp_encryption"><?php echo esc_html__('Encryption', 'coding-bunny-mail-smtp'); ?></label></th>
							<td>
								<select id="codingbunny_mail_smtp_encryption" name="codingbunny_mail_smtp_encryption" <?php disabled($this->is_constant('encryption')); ?> aria-label="<?php echo esc_attr__('SMTP Encryption', 'coding-bunny-mail-smtp'); ?>">
									<option value="none" <?php selected($encryption, 'none'); ?>><?php echo esc_html__('None', 'coding-bunny-mail-smtp'); ?></option>
									<option value="tls" <?php selected($encryption, 'tls'); ?>><?php echo esc_html__('TLS', 'coding-bunny-mail-smtp'); ?></option>
									<option value="ssl" <?php selected($encryption, 'ssl'); ?>><?php echo esc_html__('SSL', 'coding-bunny-mail-smtp'); ?></option>
								</select>
								<?php $this->render_constant_note('encryption'); ?>
							</td>
						</tr>
						<tr>
							<th><label for="codingbunny_mail_smtp_auth"><?php echo esc_html__('User Authentication', 'coding-bunny-mail-smtp'); ?></label></th>
							<td>
								<input type="hidden" name="codingbunny_mail_smtp_auth" value="0" />
								<label class="cbsmtp-toggle-label" for="codingbunny_mail_smtp_auth">
									<input type="checkbox" class="cbsmtp-toggle" id="codingbunny_mail_smtp_auth" name="codingbunny_mail_smtp_auth" value="1" <?php checked($auth, 1); ?> <?php disabled($this->is_constant('auth')); ?> aria-checked="<?php echo $auth ? 'true' : 'false'; ?>" aria-label="<?php echo esc_attr__('SMTP requires authentication', 'coding-bunny-mail-smtp'); ?>" />
									<span class="cbsmtp-slider" aria-hidden="true"></span>
									<span class="cbsmtp-toggle-text"><?php echo esc_html__('Enable if your SMTP server requires a username and password.', 'coding-bunny-mail-smtp'); ?></span>
								</label>
								<?php $this->render_constant_note('auth'); ?>
							</td>
						</tr>
						<tr>
							<th><label for="codingbunny_mail_smtp_username"><?php echo esc_html__('SMTP Username', 'coding-bunny-mail-smtp'); ?></label></th>
							<td>
								<input type="text" id="codingbunny_mail_smtp_username" name="codingbunny_mail_smtp_username" value="<?php echo esc_attr($username); ?>" class="regular-text" <?php disabled($this->is_constant('username')); ?> aria-label="<?php echo esc_attr__('SMTP Username', 'coding-bunny-mail-smtp'); ?>">
								<?php $this->render_constant_note('username'); ?>
							</td>
						</tr>
						<tr>
							<th><label for="codingbunny_mail_smtp_password"><?php echo esc_html__('SMTP Password', 'coding-bunny-mail-smtp'); ?></label></th>
							<td>
								<input type="password" id="codingbunny_mail_smtp_password" name="codingbunny_mail_smtp_password" value="" placeholder="<?php echo ($pwd_status === 'set') ? esc_attr('••••••••') : ''; ?>" class="regular-text" autocomplete="new-password" <?php disabled($pwd_status === 'constant'); ?> aria-describedby="cbsmtp-password-status" aria-label="<?php echo esc_attr__('SMTP Password', 'coding-bunny-mail-smtp'); ?>">
								<?php if ($pwd_status === 'constant') : ?>
									<span id="cbsmtp-password-status" class="notice notice-info" aria-live="polite">
										<?php
										echo wp_kses(
											sprintf(
												/* translators: %s = PHP constant name */
												__('Password defined in wp-config.php via %s.', 'coding-bunny-mail-smtp'),
												'<code>' . esc_html($this->constant_map['password']) . '</code>'
											),
											['code' => []]
										);
										?>
									</span>
								<?php elseif ($pwd_status === 'none') : ?>
									<span id="cbsmtp-password-status" class="notice notice-warning" aria-live="polite"><?php echo esc_html__('No password set.', 'coding-bunny-mail-smtp'); ?></span>
								<?php elseif ($pwd_status === 'set') : ?>
									<span id="cbsmtp-password-status" class="notice notice-success" aria-live="polite"><?php echo esc_html__('Password set correctly. Leave the field empty to keep it.', 'coding-bunny-mail-smtp'); ?></span>
								<?php else : ?>
									<span id="cbsmtp-password-status" class="notice notice-error" aria-live="polite"><?php echo esc_html__('Error — re-enter password to correct.', 'coding-bunny-mail-smtp'); ?></span>
								<?php endif; ?>
							</td>
						</tr>
						<tr>
							<td colspan="2" class="cbsmtp-full-row"><p class="notice notice-warning"><?php
								$warning_text = sprintf(
									/* translators: %1$s and %2$s = line break tags */
									__('To ensure that your emails do not end up in spam, make sure that the "From Email" address uses the same domain as your SMTP server.%1$sAlso, verify that the SPF, DKIM, and DMARC records are configured correctly in your DNS panel.%2$sUsing generic addresses (such as @gmail.com) as the sender on third-party servers is strongly discouraged.', 'coding-bunny-mail-smtp'),
									'<br />',
									'<br />'
								);
								echo wp_kses($warning_text, ['br' => []]);
							?></p></td>
						</tr>
						<tr>
							<th><label for="codingbunny_mail_smtp_from_email"><?php echo esc_html__('From Email', 'coding-bunny-mail-smtp'); ?></label></th>
							<td>
								<input type="email" id="codingbunny_mail_smtp_from_email" name="codingbunny_mail_smtp_from_email" value="<?php echo esc_attr($from_email); ?>" class="regular-text" <?php disabled($this->is_constant('from_email')); ?> aria-label="<?php echo esc_attr__('From email', 'coding-bunny-mail-smtp'); ?>">
								<?php $this->render_constant_note('from_email'); ?>
							</td>
						</tr>
						<tr>
							<th><label for="codingbunny_mail_smtp_from_name"><?php echo esc_html__('From Name', 'coding-bunny-mail-smtp'); ?></label></th>
							<td>
								<input type="text" id="codingbunny_mail_smtp_from_name" name="codingbunny_mail_smtp_from_name" value="<?php echo esc_attr($from_name); ?>" class="regular-text" <?php disabled($this->is_constant('from_name')); ?> aria-label="<?php echo esc_attr__('From name', 'coding-bunny-mail-smtp'); ?>">
								<?php $this->render_constant_note('from_name'); ?>
							</td>
						</tr>
					</table>
					<?php submit_button(esc_html__('Save Settings', 'coding-bunny-mail-smtp'), 'primary', 'submit', true, ['aria-label' => esc_attr__('Save CodingBunny Mail SMTP settings', 'coding-bunny-mail-smtp')]); ?>
				</form>
			</div>
					<?php elseif ('test' === $current_tab) : ?>
			<div class="cbsmtp-section">
				<h3 class="cbsmtp-section-title"><?php echo esc_html__('Test Email', 'coding-bunny-mail-smtp'); ?></h3>
				<p><?php echo esc_html__('Send a test email to verify that the settings are correct.', 'coding-bunny-mail-smtp'); ?></p>
				<form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" aria-label="<?php echo esc_attr__('Send test email form', 'coding-bunny-mail-smtp'); ?>">
					<input type="hidden" name="action" value="codingbunny_test_email">
					<?php wp_nonce_field('codingbunny_test_action', 'codingbunny_test_nonce'); ?>
					<table class="form-table">
						<tr>
							<th><label for="test_email"><?php echo esc_html__('Send test email to', 'coding-bunny-mail-smtp'); ?></label></th>
							<td><input type="email" id="test_email" name="test_email" value="<?php echo esc_attr($test_email_value); ?>" class="regular-text" aria-label="<?php echo esc_attr__('Test email recipient', 'coding-bunny-mail-smtp'); ?>"><input type="submit" name="codingbunny_save_test" class="button button-primary cbsmtp-inline-button" value="<?php echo esc_attr__('Save Mail', 'coding-bunny-mail-smtp'); ?>" aria-label="<?php echo esc_attr__('Save test mail address', 'coding-bunny-mail-smtp'); ?>"></td>
						</tr>
					</table>
					<p class="submit">
						<input type="submit" name="codingbunny_send_test" class="button button-primary" value="<?php echo esc_attr__('Send Test Email', 'coding-bunny-mail-smtp'); ?>" aria-label="<?php echo esc_attr__('Send test email', 'coding-bunny-mail-smtp'); ?>">
					</p>
				</form>
			</div>
					<?php else : ?>
			<div class="cbsmtp-section">
				<h3 class="cbsmtp-section-title"><?php echo esc_html__('Failed Emails Log', 'coding-bunny-mail-smtp'); ?></h3>
				<p><?php echo esc_html__('Emails that WordPress fails to send are recorded here. Only the date, recipients, subject and error are stored: the message content is never saved.', 'coding-bunny-mail-smtp'); ?></p>
				<form method="post" action="options.php" aria-label="<?php echo esc_attr__('Failed emails log settings form', 'coding-bunny-mail-smtp'); ?>">
					<?php settings_fields(CODINGBUNNY_MAIL_SMTP_LOG_GROUP); ?>
					<table class="form-table">
						<tr>
							<th><label for="codingbunny_mail_smtp_log_enabled"><?php echo esc_html__('Enable Log', 'coding-bunny-mail-smtp'); ?></label></th>
							<td>
								<input type="hidden" name="codingbunny_mail_smtp_log_enabled" value="0" />
								<label class="cbsmtp-toggle-label" for="codingbunny_mail_smtp_log_enabled">
									<input type="checkbox" class="cbsmtp-toggle" id="codingbunny_mail_smtp_log_enabled" name="codingbunny_mail_smtp_log_enabled" value="1" <?php checked($log_enabled, 1); ?> />
									<span class="cbsmtp-slider" aria-hidden="true"></span>
									<span class="cbsmtp-toggle-text"><?php echo esc_html__('Record emails that fail to send.', 'coding-bunny-mail-smtp'); ?></span>
								</label>
							</td>
						</tr>
						<tr>
							<th><label for="codingbunny_mail_smtp_log_retention"><?php echo esc_html__('Keep Entries For', 'coding-bunny-mail-smtp'); ?></label></th>
							<td>
								<input type="number" id="codingbunny_mail_smtp_log_retention" name="codingbunny_mail_smtp_log_retention" value="<?php echo esc_attr($log_retention); ?>" class="small-text" min="1" max="365" aria-describedby="cbsmtp-retention-description">
								<?php echo esc_html__('days', 'coding-bunny-mail-smtp'); ?>
								<p class="description" id="cbsmtp-retention-description">
									<?php
									echo esc_html(
										sprintf(
											/* translators: %d = maximum number of log entries */
											__('Older entries are deleted automatically every day. A maximum of %d entries is kept.', 'coding-bunny-mail-smtp'),
											CODINGBUNNY_MAIL_SMTP_LOG_MAX
										)
									);
									?>
								</p>
							</td>
						</tr>
					</table>
					<?php submit_button(esc_html__('Save Log Settings', 'coding-bunny-mail-smtp'), 'primary', 'submit', true); ?>
				</form>
				<?php if (empty($log)) : ?>
					<p class="cbsmtp-log-empty"><?php echo esc_html__('No failed emails recorded.', 'coding-bunny-mail-smtp'); ?></p>
				<?php else : ?>
					<div class="cbsmtp-log-wrapper">
						<table class="widefat striped cbsmtp-log-table">
							<thead>
								<tr>
									<th scope="col"><?php echo esc_html__('Date', 'coding-bunny-mail-smtp'); ?></th>
									<th scope="col"><?php echo esc_html__('Recipients', 'coding-bunny-mail-smtp'); ?></th>
									<th scope="col"><?php echo esc_html__('Subject', 'coding-bunny-mail-smtp'); ?></th>
									<th scope="col"><?php echo esc_html__('Error', 'coding-bunny-mail-smtp'); ?></th>
								</tr>
							</thead>
							<tbody>
								<?php foreach ($log as $entry) : ?>
									<tr>
										<td class="cbsmtp-log-date"><?php echo esc_html(wp_date($date_format, (int) $entry['time'])); ?></td>
										<td><?php echo esc_html($entry['to'] ?? ''); ?></td>
										<td><?php echo esc_html($entry['subject'] ?? ''); ?></td>
										<td><?php echo esc_html($entry['error'] ?? ''); ?></td>
									</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					</div>
					<form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" class="cbsmtp-clear-log-form" aria-label="<?php echo esc_attr__('Clear failed emails log form', 'coding-bunny-mail-smtp'); ?>">
						<input type="hidden" name="action" value="codingbunny_clear_log">
						<?php wp_nonce_field('codingbunny_clear_log_action', 'codingbunny_clear_log_nonce'); ?>
						<?php submit_button(esc_html__('Clear Log', 'coding-bunny-mail-smtp'), 'delete', 'codingbunny_clear_log', true); ?>
					</form>
				<?php endif; ?>
			</div>
					<?php endif; ?>
				</div>
			</div>
		</div>
		<?php
	}

	public function configure_smtp($phpmailer) {
		$enabled = $this->get_setting('enabled');
		$host    = trim((string) $this->get_setting('host'));

		if (!$enabled || $host === '') return;

		$phpmailer->isSMTP();
		$phpmailer->Host = $host;
		$phpmailer->Port = (int) $this->get_setting('port');

		$auth = $this->get_setting('auth');
		$phpmailer->SMTPAuth = (bool) $auth;

		if ($auth) {
			$phpmailer->Username = (string) $this->get_setting('username');
			$phpmailer->Password = (string) $this->get_setting('password');
		} else {
			$phpmailer->Username = '';
			$phpmailer->Password = '';
		}

		$encryption = $this->get_setting('encryption');
		$phpmailer->SMTPSecure = ($encryption !== 'none') ? $encryption : '';

		$from_email = $this->get_setting('from_email');
		$from_name  = $this->get_setting('from_name');

		if ($from_email && is_email($from_email)) {
			$name = ($from_name !== '') ? $from_name : 'WordPress';
			$phpmailer->setFrom($from_email, $name);
		} elseif ($from_name !== '') {
			$phpmailer->FromName = $from_name;
		}
	}
}

new CodingBunny_Mail_SMTP();

function codingbunny_mail_smtp_add_settings_link($links) {
	$settings_link = '<a href="' . esc_url(admin_url('options-general.php?page=' . CODINGBUNNY_MAIL_SMTP_SLUG)) . '">' . esc_html__('Settings', 'coding-bunny-mail-smtp') . '</a>';
	array_unshift($links, $settings_link);
	return $links;
}
add_filter('plugin_action_links_' . plugin_basename(__FILE__), 'codingbunny_mail_smtp_add_settings_link');

register_activation_hook(__FILE__, 'codingbunny_mail_smtp_activate');
function codingbunny_mail_smtp_activate() {
	if (get_option('codingbunny_mail_smtp_password') === false) {
		add_option('codingbunny_mail_smtp_password', '', '', false);
	}
	if (!wp_next_scheduled(CODINGBUNNY_MAIL_SMTP_CRON_HOOK)) {
		wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', CODINGBUNNY_MAIL_SMTP_CRON_HOOK);
	}
}

register_deactivation_hook(__FILE__, 'codingbunny_mail_smtp_deactivate');
function codingbunny_mail_smtp_deactivate() {
	wp_clear_scheduled_hook(CODINGBUNNY_MAIL_SMTP_CRON_HOOK);
}

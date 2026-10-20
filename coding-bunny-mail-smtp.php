<?php

/**
* Plugin Name: CodingBunny Mail SMTP
* Description: Configure an SMTP server to send emails from your WordPress site. Simple, lightweight, and easy to set up.
* Version: 1.0.7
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
define('CODINGBUNNY_MAIL_SMTP_DNS_GROUP', 'codingbunny_mail_smtp_dns_group');
define('CODINGBUNNY_MAIL_SMTP_VERSION', '1.0.7');
define('CODINGBUNNY_MAIL_SMTP_LOG_OPTION', 'codingbunny_mail_smtp_log');
define('CODINGBUNNY_MAIL_SMTP_LOG_MAX', 100);
define('CODINGBUNNY_MAIL_SMTP_CRON_HOOK', 'codingbunny_mail_smtp_prune_log');

class CodingBunny_Mail_SMTP {

	private const NOTICE_TRANSIENT = 'cbsmtp_admin_notice';

	private const CIPHER_PREFIX = 'cbsmtp2:';

	private const DNS_CACHE_PREFIX = 'cbsmtp_dns_';

	private $skip_password_sanitize = false;

	private $mail_error = '';

	private $test_transport = [];

	private $test_server_lines = [];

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
		add_action('admin_init', [$this, 'maybe_upgrade_password']);
		add_action('phpmailer_init', [$this, 'configure_smtp']);
		add_action('admin_enqueue_scripts', [$this, 'enqueue_admin_assets']);
		add_action('admin_post_codingbunny_test_email', [$this, 'handle_test_email']);
		add_action('admin_post_codingbunny_clear_log', [$this, 'handle_clear_log']);
		add_action('admin_post_codingbunny_dns_refresh', [$this, 'handle_dns_refresh']);
		add_action('admin_notices', [$this, 'display_admin_notices']);
		add_action('wp_mail_failed', [$this, 'capture_mail_error']);
		add_action(CODINGBUNNY_MAIL_SMTP_CRON_HOOK, [$this, 'prune_log']);
	}

	private function get_encryption_key() {
		return hash_hkdf('sha256', wp_salt('auth') . wp_salt('secure_auth'), 32, 'codingbunny-mail-smtp-password');
	}

	private function can_use_gcm() {
		if (!function_exists('openssl_encrypt') || !function_exists('openssl_get_cipher_methods')) return false;
		return in_array('aes-256-gcm', array_map('strtolower', openssl_get_cipher_methods()), true);
	}

	private function encrypt($plain) {
		$plain = (string) $plain;
		if ($plain === '') return '';

		if (!$this->can_use_gcm()) return false;

		try {
			$iv = random_bytes(12);
		} catch (Throwable $e) {
			return false;
		}

		$tag = '';
		$ct  = openssl_encrypt($plain, 'aes-256-gcm', $this->get_encryption_key(), OPENSSL_RAW_DATA, $iv, $tag, self::CIPHER_PREFIX, 16);

		if ($ct === false || strlen($tag) !== 16) return false;

		return self::CIPHER_PREFIX . base64_encode($iv . $tag . $ct);
	}

	private function is_legacy_ciphertext($stored) {
		$stored = (string) $stored;
		return $stored !== '' && strpos($stored, self::CIPHER_PREFIX) !== 0;
	}

	private function decrypt($stored) {
		$stored = (string) $stored;
		if ($stored === '' || !function_exists('openssl_decrypt')) return '';

		if ($this->is_legacy_ciphertext($stored)) {
			return $this->decrypt_legacy($stored);
		}

		$raw = base64_decode(substr($stored, strlen(self::CIPHER_PREFIX)), true);
		if ($raw === false || strlen($raw) < 29) return '';

		$plain = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', $this->get_encryption_key(), OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16), self::CIPHER_PREFIX);

		return ($plain !== false) ? $plain : '';
	}

	private function decrypt_legacy($stored) {
		$raw = base64_decode((string) $stored, true);
		if ($raw === false || strlen($raw) < 17) return '';

		$iv = substr($raw, 0, 16);
		$ct = substr($raw, 16);

		foreach ([wp_salt('auth') . home_url(), wp_salt('auth')] as $material) {
			$plain = openssl_decrypt($ct, 'AES-256-CBC', hash('sha256', $material, true), OPENSSL_RAW_DATA, $iv);
			if ($plain !== false) {
				return $plain;
			}
		}

		return '';
	}

	public function maybe_upgrade_password() {
		if ($this->is_constant('password')) return;

		$stored = (string) get_option('codingbunny_mail_smtp_password', '');
		if (!$this->is_legacy_ciphertext($stored)) return;

		$plain = $this->decrypt_legacy($stored);
		if ($plain === '' || $this->is_placeholder_password($plain)) return;

		$encrypted = $this->encrypt($plain);
		if (!is_string($encrypted) || $encrypted === '') return;

		$this->skip_password_sanitize = true;
		update_option('codingbunny_mail_smtp_password', $encrypted, false);
		$this->skip_password_sanitize = false;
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
		if ($this->skip_password_sanitize) {
			return (string) $new;
		}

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

	public function sanitize_provider($value) {
		if ($this->is_constant('host')) {
			return (string) get_option('codingbunny_mail_smtp_provider', 'custom');
		}
		$value = sanitize_key((string) $value);
		return array_key_exists($value, $this->get_providers()) ? $value : 'custom';
	}

	public function sanitize_dkim_selector($value) {
		$parts = preg_split('/[\s,;]+/', strtolower((string) $value), -1, PREG_SPLIT_NO_EMPTY);
		$clean = [];

		foreach ((array) $parts as $part) {
			$part = preg_replace('/[^a-z0-9._-]/', '', $part);

			$marker = strpos($part, '._domainkey');
			if ($marker !== false) {
				$part = substr($part, 0, $marker);
			}

			$part = trim($part, '.');
			if ($part !== '' && $part !== '_domainkey') {
				$clean[] = $part;
			}
		}

		return implode(', ', array_slice(array_unique($clean), 0, 5));
	}

	private function get_site_domain() {
		$host = strtolower((string) wp_parse_url(network_home_url(), PHP_URL_HOST));
		return (0 === strpos($host, 'www.')) ? substr($host, 4) : $host;
	}

	private function get_provider() {
		$provider  = (string) get_option('codingbunny_mail_smtp_provider', 'custom');
		$providers = $this->get_providers();
		return array_key_exists($provider, $providers) ? $provider : 'custom';
	}

	private function get_providers() {
		$login_note = __('Use the full email address as username and the mailbox password.', 'coding-bunny-mail-smtp');

		$providers = [
			'custom'       => [
				'label' => __('Other / Custom', 'coding-bunny-mail-smtp'),
				'host'  => '',
			],
			'aruba'        => [
				'label'      => 'Aruba',
				'host'       => 'smtps.aruba.it',
				'port'       => 465,
				'encryption' => 'ssl',
				'note'       => $login_note,
				'spf'        => '_spf.aruba.it',
			],
			'register'     => [
				'label'      => 'Register.it',
				'host'       => 'authsmtp.securemail.pro',
				'port'       => 465,
				'encryption' => 'ssl',
				'note'       => $login_note,
			],
			'ionos'        => [
				'label'      => 'IONOS',
				'host'       => 'smtp.ionos.it',
				'port'       => 587,
				'encryption' => 'tls',
				'note'       => $login_note,
				'spf'        => '_spf-eu.ionos.com',
			],
			'siteground'   => [
				'label'      => 'SiteGround',
				'host'       => 'mail.' . $this->get_site_domain(),
				'port'       => 465,
				'encryption' => 'ssl',
				'note'       => __('Use the full email address as username. If the SSL certificate does not match, use the server hostname shown in Site Tools > Email > Accounts > Mail Configuration.', 'coding-bunny-mail-smtp'),
				'dkim'       => 'default',
			],
			'gmail'        => [
				'label'      => 'Gmail / Google Workspace',
				'host'       => 'smtp.gmail.com',
				'port'       => 587,
				'encryption' => 'tls',
				'note'       => __('Requires 2-Step Verification and an App Password: the normal Google password does not work. Google always sends from the authenticated account or from an alias configured in Gmail.', 'coding-bunny-mail-smtp'),
				'spf'        => '_spf.google.com',
				'dkim'       => 'google',
			],
			'microsoft365' => [
				'label'      => 'Microsoft 365 / Outlook',
				'host'       => 'smtp.office365.com',
				'port'       => 587,
				'encryption' => 'tls',
				'note'       => __('SMTP AUTH must be enabled for the mailbox in the Microsoft 365 admin center. Microsoft is phasing out password authentication: check that it is still available for your account.', 'coding-bunny-mail-smtp'),
				'spf'        => 'spf.protection.outlook.com',
				'dkim'       => 'selector1, selector2',
			],
			'brevo'        => [
				'label'      => 'Brevo',
				'host'       => 'smtp-relay.brevo.com',
				'port'       => 587,
				'encryption' => 'tls',
				'note'       => __('Use the SMTP login and the SMTP key shown in Brevo under SMTP & API, not your account password. The From Email must be a sender verified in Brevo.', 'coding-bunny-mail-smtp'),
				'dkim'       => 'brevo1, brevo2',
			],
			'sendgrid'     => [
				'label'      => 'SendGrid',
				'host'       => 'smtp.sendgrid.net',
				'port'       => 587,
				'encryption' => 'tls',
				'username'   => 'apikey',
				'note'       => __('The username is always "apikey" and the password is an API key with Mail Send permission. The From Email must be a verified sender or belong to an authenticated domain.', 'coding-bunny-mail-smtp'),
				'dkim'       => 's1, s2',
			],
			'mailgun'      => [
				'label'      => 'Mailgun',
				'host'       => 'smtp.mailgun.org',
				'port'       => 587,
				'encryption' => 'tls',
				'note'       => __('Use the SMTP credentials of your sending domain. For domains in the EU region use smtp.eu.mailgun.org.', 'coding-bunny-mail-smtp'),
			],
		];

		$providers = (array) apply_filters('codingbunny_mail_smtp_providers', $providers);

		foreach ($providers as $key => $provider) {
			$providers[$key] = wp_parse_args((array) $provider, [
				'label'      => (string) $key,
				'host'       => '',
				'port'       => 587,
				'encryption' => 'tls',
				'auth'       => 1,
				'username'   => '',
				'note'       => '',
				'spf'        => '',
				'dkim'       => '',
			]);
		}

		if (!isset($providers['custom'])) {
			$providers = ['custom' => ['label' => __('Other / Custom', 'coding-bunny-mail-smtp'), 'host' => '', 'port' => 587, 'encryption' => 'tls', 'auth' => 1, 'username' => '', 'note' => '', 'spf' => '', 'dkim' => '']] + $providers;
		}

		return $providers;
	}

	private function get_providers_for_script() {
		$data = [];

		foreach ($this->get_providers() as $key => $provider) {
			$data[$key] = [
				'host'       => (string) $provider['host'],
				'port'       => (int) $provider['port'],
				'encryption' => $this->sanitize_encryption($provider['encryption']),
				'auth'       => (int) (bool) $provider['auth'],
				'username'   => (string) $provider['username'],
				'note'       => (string) $provider['note'],
			];
		}

		return $data;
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

		wp_add_inline_script('cbsmtp-admin', 'window.cbsmtpProviders = ' . wp_json_encode($this->get_providers_for_script()) . ';', 'before');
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
			CODINGBUNNY_MAIL_SMTP_GROUP,
			'codingbunny_mail_smtp_provider',
			[
				'sanitize_callback' => [$this, 'sanitize_provider'],
				'default'           => 'custom',
			]
		);

		register_setting(
			CODINGBUNNY_MAIL_SMTP_DNS_GROUP,
			'codingbunny_mail_smtp_dkim_selector',
			[
				'sanitize_callback' => [$this, 'sanitize_dkim_selector'],
				'default'           => '',
			]
		);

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

	private function set_notice($status, $message, $expiration = 30) {
		set_transient(self::NOTICE_TRANSIENT, ['status' => $status, 'message' => $message], $expiration);
	}

	private function redirect_to_settings($tab = '', array $args = []) {
		$url = admin_url('options-general.php?page=' . CODINGBUNNY_MAIL_SMTP_SLUG);
		if ('' !== $tab) {
			$args = array_merge(['tab' => $tab], $args);
		}
		if (!empty($args)) {
			$url = add_query_arg($args, $url);
		}
		wp_safe_redirect($url);
		exit;
	}

	private function get_test_result_key() {
		return 'cbsmtp_test_result_' . get_current_user_id();
	}

	private function set_test_result($status, $message, array $details = []) {
		set_transient(
			$this->get_test_result_key(),
			[
				'status'  => $status,
				'message' => $message,
				'details' => $details,
			],
			10 * MINUTE_IN_SECONDS
		);
	}

	private function get_test_result() {
		$key    = $this->get_test_result_key();
		$result = get_transient($key);

		if (is_array($result)) {
			delete_transient($key);
			return $result;
		}

		$fallback = isset($_GET['cbsmtp_test']) ? sanitize_key(wp_unslash($_GET['cbsmtp_test'])) : '';

		$messages = [
			'success' => __('The test email was accepted by the mail server. Details are not available because the result could not be stored: check whether your site uses an object cache that is not working correctly.', 'coding-bunny-mail-smtp'),
			'warning' => __('The test email was handed to the PHP mail() function instead of SMTP. Details are not available because the result could not be stored.', 'coding-bunny-mail-smtp'),
			'error'   => __('Failed to send test email. Details are not available because the result could not be stored: check the Failed Emails Log section.', 'coding-bunny-mail-smtp'),
		];

		if (isset($messages[$fallback])) {
			return [
				'status'  => $fallback,
				'message' => $messages[$fallback],
				'details' => [],
			];
		}

		return null;
	}

	public function capture_test_transport($phpmailer) {
		$this->test_transport = [
			'mailer' => (string) $phpmailer->Mailer,
			'host'   => (string) $phpmailer->Host,
			'port'   => (int) $phpmailer->Port,
			'secure' => (string) $phpmailer->SMTPSecure,
			'from'   => (string) $phpmailer->From,
		];

		if ('smtp' === $phpmailer->Mailer) {
			$phpmailer->SMTPDebug   = 2;
			$phpmailer->Debugoutput = function ($line, $level = 0) {
				$this->collect_server_line($line);
			};
		}
	}

	private function collect_server_line($line) {
		$line = trim((string) $line);
		if ('' === $line) return;

		if (0 === strpos($line, 'SERVER -> CLIENT:')) {
			$line = trim(substr($line, strlen('SERVER -> CLIENT:')));
		} elseif (false === stripos($line, 'error') && false === stripos($line, 'connect')) {
			return;
		}

		$this->test_server_lines[] = $this->truncate(sanitize_text_field($line), 200);
		$this->test_server_lines   = array_slice($this->test_server_lines, -20);
	}

	private function build_test_details() {
		$details = [];
		$mailer  = $this->test_transport['mailer'] ?? '';

		if ('smtp' === $mailer) {
			$secure    = $this->test_transport['secure'] !== '' ? strtoupper($this->test_transport['secure']) : __('no encryption', 'coding-bunny-mail-smtp');
			$details[] = sprintf(
				/* translators: 1: SMTP host, 2: SMTP port, 3: encryption */
				__('Method: SMTP, server %1$s:%2$d (%3$s)', 'coding-bunny-mail-smtp'),
				$this->test_transport['host'],
				$this->test_transport['port'],
				$secure
			);
		} elseif ('' !== $mailer) {
			$details[] = sprintf(
				/* translators: %s = PHPMailer transport name */
				__('Method: %s (SMTP not active)', 'coding-bunny-mail-smtp'),
				'mail' === $mailer ? 'PHP mail()' : $mailer
			);
		}

		if (!empty($this->test_transport['from'])) {
			$details[] = sprintf(
				/* translators: %s = sender email address */
				__('Sender: %s', 'coding-bunny-mail-smtp'),
				$this->test_transport['from']
			);
		}

		return [
			'summary' => $details,
			'server'  => $this->test_server_lines,
		];
	}

	public function handle_test_email() {
		if (!current_user_can('manage_options')) {
			wp_die(esc_html__('You do not have sufficient permissions to access this page.', 'coding-bunny-mail-smtp'));
		}

		check_admin_referer('codingbunny_test_action', 'codingbunny_test_nonce');

		$to = sanitize_email(wp_unslash($_POST['test_email'] ?? ''));

		if (!is_email($to)) {
			$this->set_test_result('error', __('Invalid email address.', 'coding-bunny-mail-smtp'));
			$this->redirect_to_settings('test', ['cbsmtp_test' => 'error']);
		}

		if (isset($_POST['codingbunny_save_test'])) {
			update_option('codingbunny_mail_smtp_test', $to);
			$this->set_test_result('success', __('Test email address saved.', 'coding-bunny-mail-smtp'));
			$this->redirect_to_settings('test');
		}

		$this->set_test_result('error', __('The test email request did not complete. The SMTP server may be unreachable from your hosting: check host, port and encryption, or ask your provider whether outgoing SMTP connections are allowed.', 'coding-bunny-mail-smtp'));

		$this->mail_error        = '';
		$this->test_transport    = [];
		$this->test_server_lines = [];

		add_action('phpmailer_init', [$this, 'capture_test_transport'], PHP_INT_MAX);
		$result = wp_mail($to, __('SMTP Test Email', 'coding-bunny-mail-smtp'), __('This is a test email from CodingBunny Mail SMTP plugin!', 'coding-bunny-mail-smtp'));
		remove_action('phpmailer_init', [$this, 'capture_test_transport'], PHP_INT_MAX);

		$details = $this->build_test_details();

		if ($result && 'smtp' === ($this->test_transport['mailer'] ?? '')) {
			update_option('codingbunny_mail_smtp_test', $to);
			$status  = 'success';
			$message = __('The SMTP server accepted the test email. If it does not arrive, check the spam folder and make sure the sender domain has valid SPF, DKIM and DMARC records.', 'coding-bunny-mail-smtp');
		} elseif ($result) {
			update_option('codingbunny_mail_smtp_test', $to);
			$status  = 'warning';
			$message = __('SMTP is not active, so the email was handed to the PHP mail() function of your hosting. It accepts the email without guaranteeing delivery: enable SMTP and enter your server details in the Settings section.', 'coding-bunny-mail-smtp');
		} else {
			$status  = 'error';
			$message = __('Failed to send test email.', 'coding-bunny-mail-smtp') . ($this->mail_error ? ' ' . $this->mail_error : '');
		}

		$this->set_test_result($status, $message, $details);
		$this->redirect_to_settings('test', ['cbsmtp_test' => $status]);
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

		$data = $wp_error->get_error_data();
		$data = is_array($data) ? $data : [];

		$entry = [
			'time'    => time(),
			'to'      => $this->extract_recipients($data['to'] ?? ''),
			'subject' => $this->truncate(sanitize_text_field((string) ($data['subject'] ?? '')), 200),
			'error'   => $this->truncate(sanitize_text_field($this->mail_error), 500),
		];

		if (!(int) get_option('codingbunny_mail_smtp_log_enabled', 1)) return;

		$this->add_log_entry($entry);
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
		$providers  = $this->get_providers();
		$provider   = $this->get_provider();

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$current_tab = isset($_GET['tab']) ? sanitize_key(wp_unslash($_GET['tab'])) : 'settings';
		if (!in_array($current_tab, ['settings', 'test', 'dns', 'log'], true)) {
			$current_tab = 'settings';
		}

		$sponsor_url      = (string) apply_filters('codingbunny_mail_smtp_sponsor_url', 'https://github.com/sponsors/CodingBunnyDev');
		$encryption_label = ['none' => __('None', 'coding-bunny-mail-smtp'), 'tls' => 'TLS', 'ssl' => 'SSL'];
		$log_count        = count($log);
		$tabs             = [
			'settings' => ['label' => __('SMTP Settings', 'coding-bunny-mail-smtp'), 'icon' => 'dashicons-admin-settings'],
			'test'     => ['label' => __('Test Email', 'coding-bunny-mail-smtp'), 'icon' => 'dashicons-email-alt'],
			'dns'      => ['label' => __('DNS Check', 'coding-bunny-mail-smtp'), 'icon' => 'dashicons-shield'],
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
							<th><label for="codingbunny_mail_smtp_provider"><?php echo esc_html__('Mail Provider', 'coding-bunny-mail-smtp'); ?></label></th>
							<td>
								<select id="codingbunny_mail_smtp_provider" name="codingbunny_mail_smtp_provider" <?php disabled($this->is_constant('host')); ?> aria-describedby="cbsmtp-provider-note">
									<?php foreach ($providers as $provider_key => $provider_data) : ?>
										<option value="<?php echo esc_attr($provider_key); ?>" <?php selected($provider, $provider_key); ?>><?php echo esc_html($provider_data['label']); ?></option>
									<?php endforeach; ?>
								</select>
								<p class="description cbsmtp-provider-note" id="cbsmtp-provider-note" aria-live="polite"><?php echo esc_html($providers[$provider]['note'] ?? ''); ?></p>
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
								<?php $sender_identity = $this->resolve_sender_identity(); ?>
								<?php if ($sender_identity['reply_to'] !== '') : ?>
									<p class="description cbsmtp-sender-note"><?php
										echo esc_html(
											sprintf(
												/* translators: %1$s = SMTP account address, %2$s = From Email address */
												__('This address does not belong to the SMTP account domain. Emails will be sent from %1$s and replies will go to %2$s.', 'coding-bunny-mail-smtp'),
												$sender_identity['from'],
												$sender_identity['reply_to']
											)
										);
									?></p>
								<?php endif; ?>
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
				<?php $test_result = $this->get_test_result(); ?>
				<?php if ($test_result) : ?>
					<?php $test_status = in_array($test_result['status'], ['success', 'warning', 'error'], true) ? $test_result['status'] : 'error'; ?>
					<div class="cbsmtp-test-result cbsmtp-test-result--<?php echo esc_attr($test_status); ?>" role="status">
						<p class="cbsmtp-test-result-message"><?php echo esc_html($test_result['message']); ?></p>
						<?php if (!empty($test_result['details']['summary'])) : ?>
							<ul class="cbsmtp-test-result-summary">
								<?php foreach ($test_result['details']['summary'] as $summary_line) : ?>
									<li><?php echo esc_html($summary_line); ?></li>
								<?php endforeach; ?>
							</ul>
						<?php endif; ?>
						<?php if (!empty($test_result['details']['server'])) : ?>
							<details class="cbsmtp-test-result-server">
								<summary><?php echo esc_html__('SMTP server responses', 'coding-bunny-mail-smtp'); ?></summary>
								<pre><?php echo esc_html(implode("\n", $test_result['details']['server'])); ?></pre>
							</details>
						<?php endif; ?>
					</div>
				<?php endif; ?>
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
					<?php elseif ('dns' === $current_tab) : ?>
			<?php
			$dns_report    = $this->get_dns_report();
			$dns_selectors = $this->get_dkim_selectors();
			$dns_labels    = [
				'good'    => __('OK', 'coding-bunny-mail-smtp'),
				'warning' => __('Attention', 'coding-bunny-mail-smtp'),
				'bad'     => __('Problem', 'coding-bunny-mail-smtp'),
			];
			$dns_names     = [
				'spf'   => 'SPF',
				'dkim'  => 'DKIM',
				'dmarc' => 'DMARC',
			];
			?>
			<div class="cbsmtp-section">
				<h3 class="cbsmtp-section-title"><?php echo esc_html__('DNS Check', 'coding-bunny-mail-smtp'); ?></h3>
				<p><?php echo esc_html__('Receiving servers use the SPF, DKIM and DMARC records of the sender domain to decide whether your emails are trustworthy. Missing or wrong records are the most common reason for emails ending up in spam or being rejected.', 'coding-bunny-mail-smtp'); ?></p>

				<?php if ('' === $dns_report['domain']) : ?>
					<div class="cbsmtp-test-result cbsmtp-test-result--warning" role="status">
						<p class="cbsmtp-test-result-message"><?php echo esc_html__('Unable to determine the sender domain. Set a valid From Email in the SMTP Settings section.', 'coding-bunny-mail-smtp'); ?></p>
					</div>
				<?php else : ?>
					<p class="cbsmtp-dns-domain">
						<?php
						echo wp_kses(
							sprintf(
								/* translators: %1$s = domain, %2$s = sender email address */
								__('Domain checked: %1$s (sender %2$s)', 'coding-bunny-mail-smtp'),
								'<strong>' . esc_html($dns_report['domain']) . '</strong>',
								esc_html($dns_report['email'])
							),
							['strong' => []]
						);
						?>
					</p>

					<?php if (!empty($dns_report['unresolved'])) : ?>
						<div class="cbsmtp-test-result cbsmtp-test-result--warning" role="status">
							<p class="cbsmtp-test-result-message"><?php echo esc_html__('Unable to query the DNS records of this domain. The domain may not exist, or the hosting server may not allow DNS lookups: check the records with an external tool or try again later.', 'coding-bunny-mail-smtp'); ?></p>
						</div>
					<?php elseif ($dns_report['free']) : ?>
						<div class="cbsmtp-test-result cbsmtp-test-result--warning" role="status">
							<p class="cbsmtp-test-result-message">
								<?php
								echo esc_html(
									sprintf(
										/* translators: %s = domain */
										__('%s is a free mailbox domain: its DNS records are managed by the provider and cannot include your server. Emails are delivered reliably only when sent through that provider’s own SMTP server with the same account. For a website, use an address on your own domain.', 'coding-bunny-mail-smtp'),
										$dns_report['domain']
									)
								);
								?>
							</p>
						</div>
					<?php else : ?>
						<div class="cbsmtp-dns-overall cbsmtp-dns-overall--<?php echo esc_attr($dns_report['overall']); ?>" role="status">
							<span class="cbsmtp-dns-light" aria-hidden="true"></span>
							<span>
								<?php
								$overall_messages = [
									'good'    => __('All records are configured correctly.', 'coding-bunny-mail-smtp'),
									'warning' => __('Some records can be improved.', 'coding-bunny-mail-smtp'),
									'bad'     => __('Some records are missing or wrong: your emails may end up in spam or be rejected.', 'coding-bunny-mail-smtp'),
								];
								echo esc_html($overall_messages[$dns_report['overall']] ?? '');
								?>
							</span>
						</div>

						<ul class="cbsmtp-dns-list">
							<?php foreach ($dns_report['checks'] as $check_key => $check) : ?>
								<?php $check_status = in_array($check['status'], ['good', 'warning', 'bad'], true) ? $check['status'] : 'warning'; ?>
								<li class="cbsmtp-dns-item cbsmtp-dns-item--<?php echo esc_attr($check_status); ?>">
									<span class="cbsmtp-dns-light" aria-hidden="true"></span>
									<div class="cbsmtp-dns-body">
										<p class="cbsmtp-dns-name">
											<?php echo esc_html($dns_names[$check_key] ?? strtoupper($check_key)); ?>
											<span class="cbsmtp-dns-badge"><?php echo esc_html($dns_labels[$check_status]); ?></span>
										</p>
										<p class="cbsmtp-dns-message"><?php echo esc_html($check['message']); ?></p>
										<?php if ('' !== $check['record']) : ?>
											<pre class="cbsmtp-dns-record"><?php echo esc_html($check['record']); ?></pre>
										<?php endif; ?>
									</div>
								</li>
							<?php endforeach; ?>
						</ul>
					<?php endif; ?>

					<p class="cbsmtp-dns-checked">
						<?php
						echo esc_html(
							sprintf(
								/* translators: %s = date and time */
								__('Last check: %s. Results are cached for one hour; DNS changes can take a few hours to propagate.', 'coding-bunny-mail-smtp'),
								wp_date($date_format, (int) $dns_report['checked'])
							)
						);
						?>
					</p>
					<form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" aria-label="<?php echo esc_attr__('Check DNS records again', 'coding-bunny-mail-smtp'); ?>">
						<input type="hidden" name="action" value="codingbunny_dns_refresh">
						<?php wp_nonce_field('codingbunny_dns_refresh_action', 'codingbunny_dns_refresh_nonce'); ?>
						<?php submit_button(esc_html__('Check Again', 'coding-bunny-mail-smtp'), 'primary', 'codingbunny_dns_refresh', false); ?>
					</form>
				<?php endif; ?>

				<form method="post" action="options.php" class="cbsmtp-dns-settings" aria-label="<?php echo esc_attr__('DKIM selector form', 'coding-bunny-mail-smtp'); ?>">
					<?php settings_fields(CODINGBUNNY_MAIL_SMTP_DNS_GROUP); ?>
					<table class="form-table">
						<tr>
							<th><label for="codingbunny_mail_smtp_dkim_selector"><?php echo esc_html__('DKIM Selector', 'coding-bunny-mail-smtp'); ?></label></th>
							<td>
								<input type="text" id="codingbunny_mail_smtp_dkim_selector" name="codingbunny_mail_smtp_dkim_selector" value="<?php echo esc_attr((string) get_option('codingbunny_mail_smtp_dkim_selector', '')); ?>" class="regular-text" placeholder="<?php echo esc_attr('' !== $dns_selectors['hint'] ? $dns_selectors['hint'] : 'default'); ?>" aria-describedby="cbsmtp-dkim-description">
								<p class="description" id="cbsmtp-dkim-description">
									<?php echo esc_html__('The selector is the part before ._domainkey in the name of the DKIM record (for example default, google or selector1). You can also paste the full record name: the selector is extracted automatically. Separate multiple selectors with commas.', 'coding-bunny-mail-smtp'); ?>
									<?php if ($dns_selectors['suggested']) : ?>
										<?php
										echo esc_html(
											sprintf(
												/* translators: %s = DKIM selectors */
												__('While the field is empty, the selectors suggested for your mail provider are checked: %s.', 'coding-bunny-mail-smtp'),
												$dns_selectors['hint']
											)
										);
										?>
									<?php endif; ?>
								</p>
							</td>
						</tr>
					</table>
					<?php submit_button(esc_html__('Save Selector', 'coding-bunny-mail-smtp'), 'primary', 'submit', true); ?>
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

	private function get_effective_from_email() {
		$identity = $this->resolve_sender_identity();
		return ($identity['from'] !== '') ? $identity['from'] : 'wordpress@' . $this->get_site_domain();
	}

	private function is_free_mailbox_domain($domain) {
		$free = [
			'gmail.com', 'googlemail.com', 'outlook.com', 'outlook.it', 'hotmail.com', 'hotmail.it',
			'live.com', 'live.it', 'msn.com', 'yahoo.com', 'yahoo.it', 'icloud.com', 'me.com',
			'aol.com', 'gmx.com', 'gmx.it', 'libero.it', 'virgilio.it', 'alice.it', 'tim.it',
			'tiscali.it', 'fastwebnet.it', 'email.it', 'inwind.it',
		];

		return in_array($domain, (array) apply_filters('codingbunny_mail_smtp_free_mailbox_domains', $free), true);
	}

	private function get_dkim_selectors() {
		$stored = (string) get_option('codingbunny_mail_smtp_dkim_selector', '');
		$hint   = (string) ($this->get_providers()[$this->get_provider()]['dkim'] ?? '');
		$source = ($stored !== '') ? $stored : $hint;

		return [
			'list'      => array_filter(array_map('trim', explode(',', $this->sanitize_dkim_selector($source)))),
			'suggested' => ($stored === '' && $hint !== ''),
			'hint'      => $hint,
		];
	}

	private function get_dns_context() {
		$email     = $this->get_effective_from_email();
		$domain    = $this->get_email_domain($email);
		$provider  = $this->get_provider();
		$selectors = $this->get_dkim_selectors();

		return [
			'email'     => $email,
			'domain'    => $domain,
			'provider'  => $provider,
			'selectors' => $selectors,
			'cache_key' => self::DNS_CACHE_PREFIX . md5($domain . '|' . implode(',', $selectors['list']) . '|' . $provider),
		];
	}

	private function lookup_txt($host) {
		if (!function_exists('dns_get_record')) return null;

		$records = @dns_get_record($host, DNS_TXT); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if (!is_array($records)) return null;

		$values = [];

		foreach ($records as $record) {
			if (!empty($record['entries']) && is_array($record['entries'])) {
				$value = implode('', $record['entries']);
			} else {
				$value = (string) ($record['txt'] ?? '');
			}

			$value = trim($value);
			if ($value !== '') {
				$values[] = $value;
			}
		}

		return $values;
	}

	private function domain_resolves($domain) {
		if (!function_exists('dns_get_record')) return false;

		foreach ([DNS_MX, DNS_A, DNS_NS] as $type) {
			$records = @dns_get_record($domain, $type); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if (!empty($records)) {
				return true;
			}
		}

		return false;
	}

	private function dns_result($status, $message, $record = '') {
		return [
			'status'  => $status,
			'message' => $message,
			'record'  => $this->truncate((string) $record, 1000),
		];
	}

	private function check_spf($domain, $provider) {
		$records = $this->lookup_txt($domain);
		if ($records === null) {
			return $this->dns_result('warning', __('The DNS lookup failed. Try again later.', 'coding-bunny-mail-smtp'));
		}

		$spf = array_values(array_filter($records, function ($record) {
			return 0 === stripos($record, 'v=spf1');
		}));

		if (empty($spf)) {
			return $this->dns_result('bad', __('No SPF record found. Receiving servers cannot verify which servers are allowed to send emails for this domain.', 'coding-bunny-mail-smtp'));
		}

		if (count($spf) > 1) {
			return $this->dns_result('bad', __('Multiple SPF records found. Only one is allowed: merge them into a single record.', 'coding-bunny-mail-smtp'), implode("\n", $spf));
		}

		$record    = $spf[0];
		$qualifier = '';

		if (preg_match('/(?:^|\s)([+?~-]?)all(?:\s|$)/i', $record, $matches)) {
			$qualifier = ($matches[1] === '') ? '+' : $matches[1];
		}

		if ($qualifier === '+') {
			return $this->dns_result('bad', __('The record ends with +all, which allows any server in the world to send emails for this domain.', 'coding-bunny-mail-smtp'), $record);
		}

		$include = (string) ($this->get_providers()[$provider]['spf'] ?? '');

		if ($include !== '' && false === stripos($record, 'include:' . $include)) {
			return $this->dns_result(
				'warning',
				sprintf(
					/* translators: %s = SPF include mechanism */
					__('The record does not contain %s, required by the selected mail provider.', 'coding-bunny-mail-smtp'),
					'include:' . $include
				),
				$record
			);
		}

		if ($qualifier === '?') {
			return $this->dns_result('warning', __('The record ends with ?all (neutral), so it does not protect the domain. Use ~all or -all.', 'coding-bunny-mail-smtp'), $record);
		}

		if ($qualifier === '' && false === stripos($record, 'redirect=')) {
			return $this->dns_result('warning', __('The record has no "all" mechanism. Add ~all or -all at the end.', 'coding-bunny-mail-smtp'), $record);
		}

		return $this->dns_result('good', __('SPF record found and valid.', 'coding-bunny-mail-smtp'), $record);
	}

	private function check_dmarc($domain) {
		$records = $this->lookup_txt('_dmarc.' . $domain);
		if ($records === null) {
			return $this->dns_result('warning', __('The DNS lookup failed. Try again later.', 'coding-bunny-mail-smtp'));
		}

		$dmarc = '';
		foreach ($records as $record) {
			if (0 === stripos($record, 'v=DMARC1')) {
				$dmarc = $record;
				break;
			}
		}

		if ($dmarc === '') {
			return $this->dns_result('bad', __('No DMARC record found. Major providers such as Gmail and Yahoo increasingly require it and may filter or reject your emails.', 'coding-bunny-mail-smtp'));
		}

		$policy = preg_match('/(?:^|;)\s*p\s*=\s*([a-z]+)/i', $dmarc, $matches) ? strtolower($matches[1]) : '';

		if ($policy === 'quarantine' || $policy === 'reject') {
			return $this->dns_result(
				'good',
				sprintf(
					/* translators: %s = DMARC policy */
					__('DMARC record found with policy p=%s.', 'coding-bunny-mail-smtp'),
					$policy
				),
				$dmarc
			);
		}

		if ($policy === 'none') {
			$message = __('DMARC record found with policy p=none: valid and compliant with Gmail and Yahoo requirements. Note: this policy does not protect the domain from spoofing; once SPF and DKIM pass you can switch to quarantine or reject.', 'coding-bunny-mail-smtp');

			if (!preg_match('/(?:^|;)\s*rua\s*=/i', $dmarc)) {
				$message .= ' ' . __('Add a rua=mailto: tag to receive the reports that show who sends emails for this domain.', 'coding-bunny-mail-smtp');
			}

			return $this->dns_result('good', $message, $dmarc);
		}

		return $this->dns_result('bad', __('The DMARC record has no valid policy (p=none, quarantine or reject).', 'coding-bunny-mail-smtp'), $dmarc);
	}

	private function check_dkim($domain, array $selectors) {
		if (empty($selectors)) {
			return $this->dns_result('warning', __('Enter the DKIM selector used by your mail provider below to check this record.', 'coding-bunny-mail-smtp'));
		}

		$found   = [];
		$lines   = [];
		$failed  = 0;

		foreach ($selectors as $selector) {
			$name    = $selector . '._domainkey.' . $domain;
			$records = $this->lookup_txt($name);

			if ($records === null) {
				$failed++;
				/* translators: %s = DKIM record name */
				$lines[] = sprintf(__('%s: lookup failed', 'coding-bunny-mail-smtp'), $name);
				continue;
			}

			$dkim = '';
			foreach ($records as $record) {
				if (false !== stripos($record, 'v=DKIM1') || preg_match('/(?:^|;)\s*p\s*=/i', $record)) {
					$dkim = $record;
					break;
				}
			}

			if ($dkim === '') {
				/* translators: %s = DKIM record name */
				$lines[] = sprintf(__('%s: not found', 'coding-bunny-mail-smtp'), $name);
			} elseif (preg_match('/(?:^|;)\s*p\s*=\s*(?:;|$)/i', $dkim)) {
				/* translators: %s = DKIM record name */
				$lines[] = sprintf(__('%s: key revoked (empty p= tag)', 'coding-bunny-mail-smtp'), $name);
			} else {
				$found[] = $selector;
				/* translators: %s = DKIM record name */
				$lines[] = sprintf(__('%s: public key found', 'coding-bunny-mail-smtp'), $name);
			}
		}

		if (!empty($found)) {
			return $this->dns_result(
				'good',
				sprintf(
					/* translators: %s = comma-separated DKIM selectors */
					__('DKIM key found for: %s.', 'coding-bunny-mail-smtp'),
					implode(', ', $found)
				),
				implode("\n", $lines)
			);
		}

		if ($failed === count($selectors)) {
			return $this->dns_result('warning', __('The DNS lookup failed. Try again later.', 'coding-bunny-mail-smtp'), implode("\n", $lines));
		}

		return $this->dns_result('bad', __('No valid DKIM key found for the selectors checked. Verify the selector name with your mail provider and that DKIM signing is enabled.', 'coding-bunny-mail-smtp'), implode("\n", $lines));
	}

	private function get_dns_report() {
		$context = $this->get_dns_context();
		$cached  = get_transient($context['cache_key']);

		if (is_array($cached)) {
			return $cached;
		}

		$report = [
			'email'   => $context['email'],
			'domain'  => $context['domain'],
			'free'    => $this->is_free_mailbox_domain($context['domain']),
			'checked' => time(),
			'checks'  => [],
			'overall' => 'warning',
		];

		if ($context['domain'] === '' || $report['free']) {
			set_transient($context['cache_key'], $report, HOUR_IN_SECONDS);
			return $report;
		}

		if (!$this->domain_resolves($context['domain'])) {
			$report['unresolved'] = true;
			set_transient($context['cache_key'], $report, 5 * MINUTE_IN_SECONDS);
			return $report;
		}

		$report['checks'] = [
			'spf'   => $this->check_spf($context['domain'], $context['provider']),
			'dkim'  => $this->check_dkim($context['domain'], $context['selectors']['list']),
			'dmarc' => $this->check_dmarc($context['domain']),
		];

		$statuses = wp_list_pluck($report['checks'], 'status');

		if (in_array('bad', $statuses, true)) {
			$report['overall'] = 'bad';
		} elseif (in_array('warning', $statuses, true)) {
			$report['overall'] = 'warning';
		} else {
			$report['overall'] = 'good';
		}

		set_transient($context['cache_key'], $report, HOUR_IN_SECONDS);

		return $report;
	}

	public function handle_dns_refresh() {
		if (!current_user_can('manage_options')) {
			wp_die(esc_html__('You do not have sufficient permissions to access this page.', 'coding-bunny-mail-smtp'));
		}

		check_admin_referer('codingbunny_dns_refresh_action', 'codingbunny_dns_refresh_nonce');

		delete_transient($this->get_dns_context()['cache_key']);
		$this->redirect_to_settings('dns');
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
		$phpmailer->SMTPSecure  = ($encryption !== 'none') ? $encryption : '';
		$phpmailer->SMTPAutoTLS = ($encryption !== 'none');
		$phpmailer->Timeout     = max(5, (int) apply_filters('codingbunny_mail_smtp_timeout', 15));

		$identity = $this->resolve_sender_identity();
		$from_name = (string) $this->get_setting('from_name');

		if ($identity['from'] !== '') {
			$name = ($from_name !== '') ? $from_name : 'WordPress';
			$phpmailer->setFrom($identity['from'], $name, false);

			if ($identity['reply_to'] !== '' && empty($phpmailer->getReplyToAddresses())) {
				$phpmailer->addReplyTo($identity['reply_to'], $name);
			}
		} elseif ($from_name !== '') {
			$phpmailer->FromName = $from_name;
		}

		if ($identity['account'] !== '') {
			$phpmailer->Sender = $identity['account'];
		}
	}

	private function get_email_domain($email) {
		$at = strrpos((string) $email, '@');
		return ($at === false) ? '' : strtolower(substr((string) $email, $at + 1));
	}

	private function resolve_sender_identity() {
		$from_email = (string) $this->get_setting('from_email');
		$username   = $this->get_setting('auth') ? trim((string) $this->get_setting('username')) : '';
		$account    = is_email($username) ? $username : '';

		$identity = [
			'from'     => is_email($from_email) ? $from_email : '',
			'reply_to' => '',
			'account'  => $account,
		];

		if ($identity['from'] === '' || $account === '') {
			return $identity;
		}

		$mismatch = $this->get_email_domain($identity['from']) !== $this->get_email_domain($account);

		if ($mismatch && apply_filters('codingbunny_mail_smtp_force_account_sender', true, $identity['from'], $account)) {
			$identity['reply_to'] = $identity['from'];
			$identity['from']     = $account;
		}

		return $identity;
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

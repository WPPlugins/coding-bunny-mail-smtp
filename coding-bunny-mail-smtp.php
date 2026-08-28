<?php

/**
* Plugin Name: CodingBunny Mail SMTP
* Plugin URI: https://coding-bunny.com/mail-smtp/
* Description: Configure an SMTP server to send emails from your WordPress site. Simple, lightweight, and easy to set up.
* Version: 1.0.4
* Requires at least: 6.0
* Requires PHP: 8.0
* Author: CodingBunny
* Author URI: https://coding-bunny.com/
* License: GPLv2 or later
* License URI: https://www.gnu.org/licenses/gpl-2.0.html
* Text Domain: coding-bunny-mail-smtp
*/

if (!defined('ABSPATH')) {
	exit;
}

define('CODINGBUNNY_MAIL_SMTP_SLUG', 'coding-bunny-mail-smtp');
define('CODINGBUNNY_MAIL_SMTP_GROUP', 'codingbunny_mail_smtp_group');
define('CODINGBUNNY_MAIL_SMTP_VERSION', '1.0.4');

class CodingBunny_Mail_SMTP {

	private $mail_error = '';

	public function __construct() {
		add_action('admin_menu', [$this, 'add_admin_menu']);
		add_action('admin_init', [$this, 'register_settings']);
		add_action('phpmailer_init', [$this, 'configure_smtp']);
		add_action('admin_enqueue_scripts', [$this, 'enqueue_admin_assets']);
		add_action('admin_post_codingbunny_test_email', [$this, 'handle_test_email']);		
		add_action('admin_notices', [$this, 'display_admin_notices']);
		add_action('wp_mail_failed', [$this, 'capture_mail_error']);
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

	public function sanitize_password($new) {
		$new = trim((string) $new);
		if ($new === '' || $new === '••••••••') {
			return (string) get_option('codingbunny_mail_smtp_password', '');
		}
		$encrypted = $this->encrypt($new);
		if ($encrypted !== false && $encrypted !== '') {
			return $encrypted;
		}
		return (string) get_option('codingbunny_mail_smtp_password', '');
	}

	private function get_password_status() {
		$stored = (string) get_option('codingbunny_mail_smtp_password', '');
		if ($stored === '') return 'none';

		$decrypted = $this->decrypt($stored);
		if ($decrypted !== '') return 'set';

		return 'corrupt';
	}

	public function enqueue_admin_assets($hook_suffix) {
		$expected_hook = 'settings_page_' . CODINGBUNNY_MAIL_SMTP_SLUG;
		if ($hook_suffix !== $expected_hook) return;

		$css_rel_path = 'assets/css/cbsmtp-styles.css';
		$css_file = plugin_dir_path(__FILE__) . $css_rel_path;
		$version = file_exists($css_file) ? filemtime($css_file) : CODINGBUNNY_MAIL_SMTP_VERSION;

		wp_register_style('cbsmtp-styles', plugin_dir_url(__FILE__) . $css_rel_path, [], $version);
		wp_enqueue_style('cbsmtp-styles');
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
	register_setting(CODINGBUNNY_MAIL_SMTP_GROUP, 'codingbunny_mail_smtp_enabled', 'intval');
	register_setting(CODINGBUNNY_MAIL_SMTP_GROUP, 'codingbunny_mail_smtp_host', 'sanitize_text_field');
	register_setting(CODINGBUNNY_MAIL_SMTP_GROUP, 'codingbunny_mail_smtp_port', 'absint');
	register_setting(CODINGBUNNY_MAIL_SMTP_GROUP, 'codingbunny_mail_smtp_encryption', 'sanitize_text_field');
	register_setting(CODINGBUNNY_MAIL_SMTP_GROUP, 'codingbunny_mail_smtp_auth', 'intval');
	register_setting(CODINGBUNNY_MAIL_SMTP_GROUP, 'codingbunny_mail_smtp_username', 'sanitize_text_field');
	register_setting(CODINGBUNNY_MAIL_SMTP_GROUP, 'codingbunny_mail_smtp_from_email', 'sanitize_email');
	register_setting(CODINGBUNNY_MAIL_SMTP_GROUP, 'codingbunny_mail_smtp_from_name', 'sanitize_text_field');
	register_setting(
	CODINGBUNNY_MAIL_SMTP_GROUP,
	'codingbunny_mail_smtp_password',
	array(
		'sanitize_callback' => [$this, 'sanitize_password'],
		'default'           => '',
	)
);
}

public function handle_test_email() {
if (!current_user_can('manage_options')) {
	wp_die(esc_html__('You do not have sufficient permissions to access this page.', 'coding-bunny-mail-smtp'));
}

check_admin_referer('codingbunny_test_action', 'codingbunny_test_nonce');

$to = sanitize_email(wp_unslash($_POST['test_email'] ?? ''));

if (!is_email($to)) {
	set_transient('cbsmtp_test_result', ['status' => 'error', 'message' => __('Invalid email address.', 'coding-bunny-mail-smtp')], 30);
	wp_safe_redirect(admin_url('options-general.php?page=' . CODINGBUNNY_MAIL_SMTP_SLUG));
	exit;
}

if (isset($_POST['codingbunny_save_test'])) {
	update_option('codingbunny_mail_smtp_test', $to);
	set_transient('cbsmtp_test_result', ['status' => 'success', 'message' => __('Test email address saved.', 'coding-bunny-mail-smtp')], 30);
	wp_safe_redirect(admin_url('options-general.php?page=' . CODINGBUNNY_MAIL_SMTP_SLUG));
	exit;
}

$this->mail_error = '';
$result = wp_mail($to, __('SMTP Test Email', 'coding-bunny-mail-smtp'), __('This is a test email from CodingBunny Mail SMTP plugin!', 'coding-bunny-mail-smtp'));

if ($result) {
	update_option('codingbunny_mail_smtp_test', $to);
	set_transient('cbsmtp_test_result', ['status' => 'success', 'message' => __('Test email sent successfully!', 'coding-bunny-mail-smtp')], 30);
} else {
	$error_msg = $this->mail_error ? ' ' . $this->mail_error : '';
	set_transient('cbsmtp_test_result', ['status' => 'error', 'message' => __('Failed to send test email.', 'coding-bunny-mail-smtp') . $error_msg], 30);
}

wp_safe_redirect(admin_url('options-general.php?page=' . CODINGBUNNY_MAIL_SMTP_SLUG));
exit;
}

public function capture_mail_error($wp_error) {
$this->mail_error = $wp_error->get_error_message();
}

public function display_admin_notices() {
$screen = get_current_screen();
if ($screen && $screen->id === 'settings_page_' . CODINGBUNNY_MAIL_SMTP_SLUG) {
	$result = get_transient('cbsmtp_test_result');
	if ($result) {
		$class = $result['status'] === 'success' ? 'notice-success' : 'notice-error';
		printf(
		'<div class="notice %1$s is-dismissible"><p>%2$s</p></div>',
		esc_attr($class),
		esc_html($result['message'])
	);
	delete_transient('cbsmtp_test_result');
}
}
}

public function settings_page() {
if (!current_user_can('manage_options')) return;

$host = get_option('codingbunny_mail_smtp_host', '');
$port = get_option('codingbunny_mail_smtp_port', 587);
$encryption = get_option('codingbunny_mail_smtp_encryption', 'tls');
$username = get_option('codingbunny_mail_smtp_username', '');
$from_email = get_option('codingbunny_mail_smtp_from_email', '');
$from_name = get_option('codingbunny_mail_smtp_from_name', '');
$enabled = (int) get_option('codingbunny_mail_smtp_enabled', 0);
$auth = (int) get_option('codingbunny_mail_smtp_auth', 1);
$test_email_value = get_option('codingbunny_mail_smtp_test', get_option('admin_email'));

$logo_rel = 'assets/images/logo.svg';
$logo_path = plugin_dir_path(__FILE__) . $logo_rel;
$logo_url = file_exists($logo_path) ? plugin_dir_url(__FILE__) . $logo_rel : '';

$pwd_status = $this->get_password_status();

?>
<div class="wrap cbsmtp-dashboard">
<h1 class="screen-reader-text"><?php echo esc_html__('CodingBunny Mail SMTP', 'coding-bunny-mail-smtp'); ?></h1>
<div class="cbsmtp-header">
	<div class="cbsmtp-header-left">
		<?php if ($logo_url) : ?>
			<img src="<?php echo esc_url($logo_url); ?>" alt="<?php echo esc_attr__('CodingBunny logo', 'coding-bunny-mail-smtp'); ?>" class="cbsmtp-logo" role="img" aria-label="<?php echo esc_attr__('CodingBunny logo', 'coding-bunny-mail-smtp'); ?>" />
		<?php else : ?>
			<div class="cbsmtp-logo-fallback" aria-hidden="false"><?php echo esc_html__('CodingBunny', 'coding-bunny-mail-smtp'); ?></div>
		<?php endif; ?>
		<div class="cbsmtp-title">
			<p>
				<?php esc_html_e('CodingBunny Mail SMTP', 'coding-bunny-mail-smtp'); ?>
				<span class="cbsmtp-version">
					v<?php echo defined('CODINGBUNNY_MAIL_SMTP_VERSION') ? esc_html(CODINGBUNNY_MAIL_SMTP_VERSION) : ''; ?>
				</span>
			</p>
		</div>
	</div>
	<div class="cbsmtp-header-right">
		<p class="cbsmtp-doc-block">
			<span class="cbsmtp-doc-text">
				<?php esc_html_e('Need help or have questions?', 'coding-bunny-mail-smtp'); ?><br />
				<a class="cbsmtp-doc-text" href="https://coding-bunny.com/doc-category/mail-smtp/" target="_blank" rel="noopener"><?php esc_html_e('Check our documentation.', 'coding-bunny-mail-smtp'); ?></a>
			</span>
		</p>
	</div>
</div>
<div class="cbsmtp-section">
	<h3><?php echo esc_html__('Settings', 'coding-bunny-mail-smtp'); ?></h3>
	<p><?php echo esc_html__('Configure SMTP as your primary sending method. If disabled, WordPress will use its default PHP mail.', 'coding-bunny-mail-smtp'); ?></p>
	<form method="post" action="options.php" aria-label="<?php echo esc_attr__('CodingBunny Mail SMTP settings form', 'coding-bunny-mail-smtp'); ?>">
		<?php settings_fields(CODINGBUNNY_MAIL_SMTP_GROUP); ?>
		<table class="form-table">
			<tr>
				<th><label for="codingbunny_mail_smtp_enabled"><?php echo esc_html__('Enable SMTP', 'coding-bunny-mail-smtp'); ?></label></th>
				<td>
					<input type="hidden" name="codingbunny_mail_smtp_enabled" value="0" />
					<label class="cbsmtp-toggle-label" for="codingbunny_mail_smtp_enabled">
						<input type="checkbox" class="cbsmtp-toggle" id="codingbunny_mail_smtp_enabled" name="codingbunny_mail_smtp_enabled" value="1" <?php checked($enabled, 1); ?> aria-checked="<?php echo $enabled ? 'true' : 'false'; ?>" aria-label="<?php echo esc_attr__('Enable SMTP', 'coding-bunny-mail-smtp'); ?>" />
						<span class="cbsmtp-slider" aria-hidden="true"></span>
						<span class="cbsmtp-toggle-text"><?php echo esc_html__('Use SMTP for sending emails.', 'coding-bunny-mail-smtp'); ?></span>
					</label>
				</td>
			</tr>
			<tr>
				<th><label for="codingbunny_mail_smtp_host"><?php echo esc_html__('SMTP Host', 'coding-bunny-mail-smtp'); ?></label></th>
				<td><input type="text" id="codingbunny_mail_smtp_host" name="codingbunny_mail_smtp_host" value="<?php echo esc_attr($host); ?>" class="regular-text" placeholder="smtp.example.com" aria-label="<?php echo esc_attr__('SMTP Host', 'coding-bunny-mail-smtp'); ?>"></td>
			</tr>
			<tr>
				<th><label for="codingbunny_mail_smtp_port"><?php echo esc_html__('SMTP Port', 'coding-bunny-mail-smtp'); ?></label></th>
				<td><input type="number" id="codingbunny_mail_smtp_port" name="codingbunny_mail_smtp_port" value="<?php echo esc_attr($port); ?>" class="small-text" placeholder="587" aria-label="<?php echo esc_attr__('SMTP Port', 'coding-bunny-mail-smtp'); ?>"></td>
			</tr>
			<tr>
				<th><label for="codingbunny_mail_smtp_encryption"><?php echo esc_html__('Encryption', 'coding-bunny-mail-smtp'); ?></label></th>
				<td>
					<select id="codingbunny_mail_smtp_encryption" name="codingbunny_mail_smtp_encryption" aria-label="<?php echo esc_attr__('SMTP Encryption', 'coding-bunny-mail-smtp'); ?>">
						<option value="none" <?php selected($encryption, 'none'); ?>><?php echo esc_html__('None', 'coding-bunny-mail-smtp'); ?></option>
						<option value="tls" <?php selected($encryption, 'tls'); ?>><?php echo esc_html__('TLS', 'coding-bunny-mail-smtp'); ?></option>
						<option value="ssl" <?php selected($encryption, 'ssl'); ?>><?php echo esc_html__('SSL', 'coding-bunny-mail-smtp'); ?></option>
					</select>
				</td>
			</tr>
			<tr>
				<th><label for="codingbunny_mail_smtp_auth"><?php echo esc_html__('User Authentication', 'coding-bunny-mail-smtp'); ?></label></th>
				<td>
					<input type="hidden" name="codingbunny_mail_smtp_auth" value="0" />
					<label class="cbsmtp-toggle-label" for="codingbunny_mail_smtp_auth">
						<input type="checkbox" class="cbsmtp-toggle" id="codingbunny_mail_smtp_auth" name="codingbunny_mail_smtp_auth" value="1" <?php checked($auth, 1); ?> aria-checked="<?php echo $auth ? 'true' : 'false'; ?>" aria-label="<?php echo esc_attr__('SMTP requires authentication', 'coding-bunny-mail-smtp'); ?>" />
						<span class="cbsmtp-slider" aria-hidden="true"></span>
						<span class="cbsmtp-toggle-text"><?php echo esc_html__('Enable if your SMTP server requires a username and password.', 'coding-bunny-mail-smtp'); ?></span>
					</label>
				</td>
			</tr>
			<tr>
				<th><label for="codingbunny_mail_smtp_username"><?php echo esc_html__('SMTP Username', 'coding-bunny-mail-smtp'); ?></label></th>
				<td><input type="text" id="codingbunny_mail_smtp_username" name="codingbunny_mail_smtp_username" value="<?php echo esc_attr($username); ?>" class="regular-text" aria-label="<?php echo esc_attr__('SMTP Username', 'coding-bunny-mail-smtp'); ?>"></td>
			</tr>
			<tr>
				<th><label for="codingbunny_mail_smtp_password"><?php echo esc_html__('SMTP Password', 'coding-bunny-mail-smtp'); ?></label></th>
				<td>
					<input type="password" id="codingbunny_mail_smtp_password" name="codingbunny_mail_smtp_password" value="<?php echo ( $pwd_status === 'set' ) ? '••••••••••••' : ''; ?>" class="regular-text" autocomplete="new-password" aria-describedby="cbsmtp-password-description cbsmtp-password-status" aria-label="<?php echo esc_attr__('SMTP Password', 'coding-bunny-mail-smtp'); ?>">
					<?php if ($pwd_status === 'none') : ?>
						<span id="cbsmtp-password-status" class="notice notice-warning" aria-live="polite"><?php echo esc_html__('No password set.', 'coding-bunny-mail-smtp'); ?></span>
					<?php elseif ($pwd_status === 'set') : ?>
						<span id="cbsmtp-password-status" class="notice notice-success" aria-live="polite"><?php echo esc_html__('Password set correctly.', 'coding-bunny-mail-smtp'); ?></span>
					<?php else : ?>
						<span id="cbsmtp-password-status" class="notice notice-error" aria-live="polite"><?php echo esc_html__('Error — re-enter password to correct.', 'coding-bunny-mail-smtp'); ?></span>
					<?php endif; ?>
				</td>
			</tr>
			<tr>
				<td colspan="2" style="padding: 0"><p class="notice notice-warning"><?php
					$warning_text = sprintf(
					/* translators: %s = line break tag */
					__( 'To ensure that your emails do not end up in spam, make sure that the "From Email" address uses the same domain as your SMTP server.%1$sAlso, verify that the SPF, DKIM, and DMARC records are configured correctly in your DNS panel.%2$sUsing generic addresses (such as @gmail.com) as the sender on third-party servers is strongly discouraged.', 'coding-bunny-mail-smtp' ),
					'<br />',
					'<br />'
				);
				echo wp_kses( $warning_text, array( 'br' => array() ) );
				?></p></td>
			</tr>
			<tr>
				<th><label for="codingbunny_mail_smtp_from_email"><?php echo esc_html__('From Email', 'coding-bunny-mail-smtp'); ?></label></th>
				<td>
					<input type="email" id="codingbunny_mail_smtp_from_email" name="codingbunny_mail_smtp_from_email" value="<?php echo esc_attr($from_email); ?>" class="regular-text" aria-label="<?php echo esc_attr__('From email', 'coding-bunny-mail-smtp'); ?>">
				</td>
			</tr>
			<tr>
				<th><label for="codingbunny_mail_smtp_from_name"><?php echo esc_html__('From Name', 'coding-bunny-mail-smtp'); ?></label></th>
				<td>
					<input type="text" id="codingbunny_mail_smtp_from_name" name="codingbunny_mail_smtp_from_name" value="<?php echo esc_attr($from_name); ?>" class="regular-text" aria-label="<?php echo esc_attr__('From name', 'coding-bunny-mail-smtp'); ?>">
				</td>
			</tr>
		</table>
		<?php submit_button(esc_html__('Save Settings', 'coding-bunny-mail-smtp'), 'primary', 'submit', true, array('aria-label' => esc_attr__('Save CodingBunny Mail SMTP settings', 'coding-bunny-mail-smtp'))); ?>
	</form>
</div>
<br>
<div class="cbsmtp-section">
	<h3><?php echo esc_html__('Test Email', 'coding-bunny-mail-smtp'); ?></h3>
	<p><?php echo esc_html__('Send a test email to verify that the settings are correct.', 'coding-bunny-mail-smtp'); ?></p>
	<form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" aria-label="<?php echo esc_attr__('Send test email form', 'coding-bunny-mail-smtp'); ?>">
		<input type="hidden" name="action" value="codingbunny_test_email">
		<?php wp_nonce_field('codingbunny_test_action', 'codingbunny_test_nonce'); ?>
		<table class="form-table">
			<tr>
				<th><label for="test_email"><?php echo esc_html__('Send test email to', 'coding-bunny-mail-smtp'); ?></label></th>
				<td><input type="email" id="test_email" name="test_email" value="<?php echo esc_attr($test_email_value); ?>" class="regular-text" aria-label="<?php echo esc_attr__('Test email recipient', 'coding-bunny-mail-smtp'); ?>"><input type="submit" name="codingbunny_save_test" class="button button-primary" style="margin-left:10px;" value="<?php echo esc_attr__('Save Mail', 'coding-bunny-mail-smtp'); ?>" aria-label="<?php echo esc_attr__('Save test mail address', 'coding-bunny-mail-smtp'); ?>"></td>
			</tr>
		</table>
		<p class="submit">
			<input type="submit" name="codingbunny_send_test" class="button button-primary" value="<?php echo esc_attr__('Send Test Email', 'coding-bunny-mail-smtp'); ?>" aria-label="<?php echo esc_attr__('Send test email', 'coding-bunny-mail-smtp'); ?>">
		</p>
	</form>
</div>
</div>
<?php
}

public function configure_smtp($phpmailer) {
$enabled = (int) get_option('codingbunny_mail_smtp_enabled', 0);
$host    = trim((string) get_option('codingbunny_mail_smtp_host', ''));

if (!$enabled || $host === '') return;

$phpmailer->isSMTP();
$phpmailer->Host = $host;
$phpmailer->Port = (int) get_option('codingbunny_mail_smtp_port', 587);

$auth = (int) get_option('codingbunny_mail_smtp_auth', 1);
$phpmailer->SMTPAuth = (bool) $auth;

if ($auth) {
$phpmailer->Username = (string) get_option('codingbunny_mail_smtp_username', '');
$pw = $this->decrypt((string) get_option('codingbunny_mail_smtp_password', ''));
$phpmailer->Password = ($pw !== '') ? $pw : '';
} else {
	$phpmailer->Username = '';
	$phpmailer->Password = '';
}

$encryption = get_option('codingbunny_mail_smtp_encryption', 'tls');
if (!in_array($encryption, ['none', 'tls', 'ssl'], true)) $encryption = 'tls';
$phpmailer->SMTPSecure = ($encryption !== 'none') ? $encryption : '';

$from_email = sanitize_email((string) get_option('codingbunny_mail_smtp_from_email', ''));
$from_name  = sanitize_text_field((string) get_option('codingbunny_mail_smtp_from_name', ''));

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
add_option('codingbunny_mail_smtp_password', '', '', 'no');
}
}
<?php

if (!defined('WP_UNINSTALL_PLUGIN')) {
	exit;
}

$codingbunny_mail_smtp_opts = [
	'codingbunny_mail_smtp_host',
	'codingbunny_mail_smtp_port',
	'codingbunny_mail_smtp_encryption',
	'codingbunny_mail_smtp_username',
	'codingbunny_mail_smtp_password',
	'codingbunny_mail_smtp_from_name',
	'codingbunny_mail_smtp_from_email',
	'codingbunny_mail_smtp_enabled',
	'codingbunny_mail_smtp_auth',
	'codingbunny_mail_smtp_test',
	'codingbunny_mail_smtp_log',
	'codingbunny_mail_smtp_log_enabled',
	'codingbunny_mail_smtp_log_retention',
	'codingbunny_mail_smtp_provider',
	'codingbunny_mail_smtp_dkim_selector'
];

foreach ($codingbunny_mail_smtp_opts as $codingbunny_mail_smtp_opt) {
	delete_option($codingbunny_mail_smtp_opt);
}

delete_transient('cbsmtp_admin_notice');
delete_transient('cbsmtp_test_result');

global $wpdb;

$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	$wpdb->prepare(
		"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
		$wpdb->esc_like('_transient_cbsmtp_dns_') . '%',
		$wpdb->esc_like('_transient_timeout_cbsmtp_dns_') . '%',
		$wpdb->esc_like('_transient_cbsmtp_test_result_') . '%'
	)
);
wp_clear_scheduled_hook('codingbunny_mail_smtp_prune_log');

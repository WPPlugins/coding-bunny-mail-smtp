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
	'codingbunny_mail_smtp_log_retention'
];

foreach ($codingbunny_mail_smtp_opts as $codingbunny_mail_smtp_opt) {
	delete_option($codingbunny_mail_smtp_opt);
}

delete_transient('cbsmtp_admin_notice');
delete_transient('cbsmtp_test_result');
wp_clear_scheduled_hook('codingbunny_mail_smtp_prune_log');

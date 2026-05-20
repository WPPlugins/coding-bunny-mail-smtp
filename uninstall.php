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
	'codingbunny_mail_smtp_test'
];

foreach ($codingbunny_mail_smtp_opts as $codingbunny_mail_smtp_opt) {
	delete_option($codingbunny_mail_smtp_opt);
}
(function () {
	'use strict';

	const defaultPorts = {
		none: '25',
		tls: '587',
		ssl: '465'
	};

	const knownPorts = Object.values(defaultPorts);

	function isEditable(field) {
		return !!field && !field.disabled;
	}

	function initPorts() {
		const encryption = document.getElementById('codingbunny_mail_smtp_encryption');
		const port = document.getElementById('codingbunny_mail_smtp_port');

		if (!isEditable(encryption) || !isEditable(port)) {
			return;
		}

		const syncPlaceholder = function () {
			const suggested = defaultPorts[encryption.value];
			if (suggested) {
				port.placeholder = suggested;
			}
		};

		syncPlaceholder();

		encryption.addEventListener('change', function () {
			const suggested = defaultPorts[encryption.value];
			const current = port.value.trim();

			syncPlaceholder();

			if (suggested && (current === '' || knownPorts.includes(current))) {
				port.value = suggested;
			}
		});
	}

	function initProviders() {
		const select = document.getElementById('codingbunny_mail_smtp_provider');
		const providers = window.cbsmtpProviders || {};

		if (!isEditable(select)) {
			return;
		}

		const host = document.getElementById('codingbunny_mail_smtp_host');
		const port = document.getElementById('codingbunny_mail_smtp_port');
		const encryption = document.getElementById('codingbunny_mail_smtp_encryption');
		const auth = document.getElementById('codingbunny_mail_smtp_auth');
		const username = document.getElementById('codingbunny_mail_smtp_username');
		const note = document.getElementById('cbsmtp-provider-note');

		const presetUsernames = Object.values(providers)
			.map(function (provider) {
				return provider.username;
			})
			.filter(Boolean);

		const showNote = function (key) {
			if (note) {
				note.textContent = providers[key] && providers[key].note ? providers[key].note : '';
			}
		};

		select.addEventListener('change', function () {
			const key = select.value;
			const preset = providers[key];

			showNote(key);

			if (!preset || key === 'custom') {
				return;
			}

			if (isEditable(host) && preset.host) {
				host.value = preset.host;
			}

			if (isEditable(encryption) && preset.encryption) {
				encryption.value = preset.encryption;
				encryption.dispatchEvent(new Event('change'));
			}

			if (isEditable(port) && preset.port) {
				port.value = String(preset.port);
			}

			if (isEditable(auth)) {
				auth.checked = !!preset.auth;
			}

			if (isEditable(username)) {
				const current = username.value.trim();

				if (preset.username && (current === '' || presetUsernames.includes(current))) {
					username.value = preset.username;
				} else if (!preset.username && presetUsernames.includes(current)) {
					username.value = '';
				}
			}
		});

		if (isEditable(host)) {
			host.addEventListener('input', function () {
				const preset = providers[select.value];

				if (select.value !== 'custom' && preset && preset.host && host.value.trim() !== preset.host) {
					select.value = 'custom';
					showNote('custom');
				}
			});
		}
	}

	function init() {
		initPorts();
		initProviders();
	}

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', init);
	} else {
		init();
	}
})();

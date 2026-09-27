(function () {
	'use strict';

	const defaultPorts = {
		none: '25',
		tls: '587',
		ssl: '465'
	};

	const knownPorts = Object.values(defaultPorts);

	function init() {
		const encryption = document.getElementById('codingbunny_mail_smtp_encryption');
		const port = document.getElementById('codingbunny_mail_smtp_port');

		if (!encryption || !port || encryption.disabled || port.disabled) {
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

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', init);
	} else {
		init();
	}
})();

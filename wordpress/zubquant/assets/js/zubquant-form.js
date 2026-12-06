document.addEventListener('DOMContentLoaded', function () {
	const form = document.querySelector('.zubquant-secure-form');
	if (!form) return;
	const L = window.zubquantFormL10n || {};
	function t(key, fallback) {
		return typeof L[key] === 'string' ? L[key] : fallback;
	}

	function showError(message) {
		let box = form.querySelector('.zubquant-form-error');
		if (!box) {
			box = document.createElement('p');
			box.className = 'zubquant-form-error';
			box.setAttribute('role', 'alert');
			box.style.color = '#b32d2e';
			form.appendChild(box);
		}
		box.textContent = message;
	}

	form.addEventListener('submit', async function (e) {
		const envInput = form.querySelector('input[name="zq_client_envelope"]');
		if (envInput && envInput.value !== '') return; // Already encrypted, proceed with submit
		e.preventDefault();

		const encryptFailed = t('encryptFailed', 'Your message could not be encrypted in this browser, so it was not sent. Please try another browser.');
		const pubKey = form.getAttribute('data-public-key');
		const senderField = form.querySelector('input[name="zq_sender"]');
		const subjectField = form.querySelector('input[name="zq_subject"]');
		const msgField = form.querySelector('textarea[name="zq_message"]');
		if (!window.ZubQuant || !envInput || !pubKey || !senderField || !msgField) {
			showError(encryptFailed);
			return;
		}

		try {
			const payload = {
				Sender: senderField.value,
				Subject: subjectField ? subjectField.value : '',
				Message: msgField.value
			};
			const envelope = await window.ZubQuant.seal(payload, pubKey);
			if (typeof envelope !== 'string' || envelope === '') {
				throw new Error('empty envelope');
			}
			envInput.value = envelope;
		} catch (_) {
			envInput.value = '';
			showError(encryptFailed);
			return;
		}
		senderField.value = '[Encrypted]';
		if (subjectField) subjectField.value = t('sealedSubject', 'Encrypted message');
		msgField.value = '[Encrypted in Browser]';
		form.submit();
	});
});

document.addEventListener('DOMContentLoaded', function () {
	const SESSION_STORAGE_KEY = 'zubquant_unlocked_privkey';
	const SESSION_EXPIRY_KEY = 'zubquant_unlocked_privkey_exp';
	const WIZARD_HANDOFF_MS = 2 * 60 * 1000;
	const L = window.zubquantL10n || {};
	function t(key, fallback) {
		return typeof L[key] === 'string' ? L[key] : fallback;
	}
	function fmt(str, value) {
		return str.split('%s').join(String(value));
	}

	// The decrypted private key lives only in this variable for the current page.
	// It is written to sessionStorage only when the user ticks "keep unlocked",
	// or briefly (2 minutes) to hand the key over after the setup wizard redirect.
	let memoryPrivKey = null;

	function clearStoredKey() {
		try {
			sessionStorage.removeItem(SESSION_STORAGE_KEY);
			sessionStorage.removeItem(SESSION_EXPIRY_KEY);
		} catch (_) {}
	}

	function readStoredKey() {
		try {
			const key = sessionStorage.getItem(SESSION_STORAGE_KEY);
			if (!key) return null;
			const exp = sessionStorage.getItem(SESSION_EXPIRY_KEY);
			if (exp !== null && !(parseInt(exp, 10) > Date.now())) {
				clearStoredKey();
				return null;
			}
			return key.startsWith('zpq1_sec_') ? key : null;
		} catch (_) {
			return null;
		}
	}

	function storeKeyForSession(privKey) {
		try {
			sessionStorage.setItem(SESSION_STORAGE_KEY, privKey);
			sessionStorage.removeItem(SESSION_EXPIRY_KEY);
		} catch (_) {}
	}

	function storeKeyForWizardHandoff(privKey) {
		try {
			sessionStorage.setItem(SESSION_STORAGE_KEY, privKey);
			sessionStorage.setItem(SESSION_EXPIRY_KEY, String(Date.now() + WIZARD_HANDOFF_MS));
		} catch (_) {}
	}

	function keepUnlockedChecked() {
		const box = document.getElementById('zq-remember-session');
		return !!(box && box.checked);
	}

	// Delegated handlers replacing inline onsubmit/onchange attributes.
	document.addEventListener('submit', function (e) {
		const form = e.target;
		if (form && form.matches && form.matches('form[data-zq-confirm]')) {
			if (!window.confirm(form.getAttribute('data-zq-confirm'))) {
				e.preventDefault();
			}
		}
	});
	document.addEventListener('change', function (e) {
		const sel = e.target;
		if (sel && sel.matches && sel.matches('select[data-zq-autosubmit]') && sel.form) {
			sel.form.submit();
		}
	});
	document.addEventListener('click', function (e) {
		const link = e.target && e.target.closest ? e.target.closest('a[data-zq-confirm]') : null;
		if (link && !window.confirm(link.getAttribute('data-zq-confirm'))) {
			e.preventDefault();
		}
	});

	function downloadRecoveryKitFile(privKey, pubKey) {
		const kitText = [
			'=============================================================',
			'ZUBQUANT POST-QUANTUM EMERGENCY RECOVERY KIT (KEEP SECRET!)',
			'Website: ' + window.location.origin,
			'Generated: ' + new Date().toISOString(),
			'=============================================================',
			'',
			'IMPORTANT SECURITY INSTRUCTIONS:',
			'1. Store this file in a secure Password Manager (1Password,',
			'   Bitwarden, Apple/Google Passwords) or an offline USB drive.',
			'2. NEVER upload this file to your public website or share it.',
			'3. If you ever forget your Master Safe Password, paste the',
			'   EMERGENCY PRIVATE KEY below into the ZubQuant Unlock box:',
			'',
			'EMERGENCY PRIVATE KEY (SECRET - UNLOCKS ALL MESSAGES):',
			privKey,
			'',
			'PUBLIC ENCAPSULATION KEY (SAFE FOR SERVER):',
			pubKey,
			'============================================================='
		].join('\n');
		const blob = new Blob([kitText], { type: 'text/plain;charset=utf-8' });
		const link = document.createElement('a');
		link.href = URL.createObjectURL(blob);
		link.download = 'zubquant-recovery-kit.txt';
		document.body.appendChild(link);
		link.click();
		document.body.removeChild(link);
	}

	async function resolveCurrentPrivateKey() {
		if (memoryPrivKey) {
			return memoryPrivKey;
		}
		let privKey = readStoredKey();
		if (privKey) {
			memoryPrivKey = privKey;
			return privKey;
		}
		const lockedVaultEl = document.getElementById('zq-locked-private-key-ref') || document.getElementById('zq-locked-private-key');
		const lockedVault = lockedVaultEl ? lockedVaultEl.value.trim() : '';
		if (!lockedVault) {
			window.alert(t('noLockedKey', 'No locked private key found on server. Please complete setup wizard.'));
			return null;
		}
		const pass = window.prompt(t('promptMasterPassword', 'Please enter your Master Safe Password to access your Emergency Recovery Key:'));
		if (!pass) {
			return null;
		}
		try {
			privKey = await window.ZubQuant.unlockPrivateKey(lockedVault, pass);
			memoryPrivKey = privKey;
			if (keepUnlockedChecked()) storeKeyForSession(privKey);
			return privKey;
		} catch (err) {
			window.alert(t('wrongMasterPassword', 'Could not unlock safe. Incorrect Master Safe Password.'));
			return null;
		}
	}

	// Dedicated handlers for post-setup banner buttons (work on any tab!)
	const redownloadBannerBtn = document.getElementById('zq-redownload-kit-btn');
	if (redownloadBannerBtn) {
		redownloadBannerBtn.addEventListener('click', async function () {
			const privKey = await resolveCurrentPrivateKey();
			if (!privKey) return;
			const pubEl = document.getElementById('zq-public-key-ref') || document.getElementById('zq-public-key');
			downloadRecoveryKitFile(privKey, pubEl ? pubEl.value : '');
		});
	}

	const copyKeyBannerBtn = document.getElementById('zq-copy-emergency-key-btn');
	if (copyKeyBannerBtn) {
		copyKeyBannerBtn.addEventListener('click', async function () {
			const privKey = await resolveCurrentPrivateKey();
			if (!privKey) return;
			let copied = false;
			if (navigator.clipboard && window.isSecureContext) {
				try {
					await navigator.clipboard.writeText(privKey);
					copied = true;
				} catch (_) {}
			}
			if (!copied) {
				const ta = document.createElement('textarea');
				ta.value = privKey;
				ta.style.position = 'fixed';
				ta.style.left = '-9999px';
				document.body.appendChild(ta);
				ta.focus();
				ta.select();
				copied = document.execCommand('copy');
				document.body.removeChild(ta);
			}
			const origText = copyKeyBannerBtn.textContent;
			copyKeyBannerBtn.textContent = t('copiedEmergencyKey', '✅ Copied Emergency Key!');
			setTimeout(function () {
				copyKeyBannerBtn.textContent = origText;
			}, 2500);
		});
	}

	// 1. Guided Onboarding Wizard Handler (Supports Standard, Restore Recovery Key, and Custom Air-Gapped Modes)
	const wizForm = document.getElementById('zq-wizard-form');
	if (wizForm) {
		const modeRadios = wizForm.querySelectorAll('input[name="zq_wiz_mode"]');
		const restoreBox = document.getElementById('zq-wiz-restore-box');
		const customPubBox = document.getElementById('zq-wiz-custom-pub-box');
		const airgapRow = document.getElementById('zq-wiz-airgap-row');
		const pass1Input = document.getElementById('zq-wiz-pass1');
		const pass2Input = document.getElementById('zq-wiz-pass2');

		function syncWizardModeUI() {
			const selected = wizForm.querySelector('input[name="zq_wiz_mode"]:checked');
			const mode = selected ? selected.value : 'generate';
			if (restoreBox) restoreBox.style.display = mode === 'restore' ? 'block' : 'none';
			if (customPubBox) customPubBox.style.display = mode === 'custom_pub' ? 'block' : 'none';
			if (airgapRow) airgapRow.style.display = mode === 'custom_pub' ? 'none' : 'block';
			if (pass1Input && pass2Input) {
				const needPass = mode !== 'custom_pub';
				pass1Input.required = needPass;
				pass2Input.required = needPass;
			}
		}
		modeRadios.forEach(function (r) {
			r.addEventListener('change', syncWizardModeUI);
		});

		wizForm.addEventListener('submit', async function (e) {
			const pubInput = document.getElementById('zq-wiz-public-key');
			if (pubInput.value !== '') return; // Already prepared, proceed with submit
			e.preventDefault();

			const selected = wizForm.querySelector('input[name="zq_wiz_mode"]:checked');
			const mode = selected ? selected.value : 'generate';
			const airgapOnly = document.getElementById('zq-wiz-airgap-only') && document.getElementById('zq-wiz-airgap-only').checked;

			// Mode C: Custom Public Key (CLI / Air-Gapped)
			if (mode === 'custom_pub') {
				const customPub = (document.getElementById('zq-wiz-custom-pub').value || '').trim();
				const customVault = (document.getElementById('zq-wiz-custom-vault').value || '').trim();
				if (!customPub.startsWith('zpq1_pub_')) {
					window.alert(t('invalidPublicKey', 'Please enter a valid ZubQuant Public Key starting with zpq1_pub_'));
					return;
				}
				pubInput.value = customPub;
				document.getElementById('zq-wiz-locked-key').value = customVault;
				wizForm.submit();
				return;
			}

			const pass1 = pass1Input.value;
			const pass2 = pass2Input.value;
			if (!airgapOnly && pass1.length < 12) {
				window.alert(t('passwordTooShort', 'Your Master Safe Password must be at least 12 characters long.'));
				return;
			}
			if (!airgapOnly && pass1 !== pass2) {
				window.alert(t('passwordMismatch', 'Master Passwords do not match. Please check and try again.'));
				return;
			}

			const btn = document.getElementById('zq-wiz-submit-btn');
			btn.disabled = true;
			btn.textContent = t('wizardGenerating', 'Generating Quantum-Safe Keys in Browser...');

			try {
				let kp;
				if (mode === 'restore') {
					const existingSec = (document.getElementById('zq-wiz-restore-sec').value || '').trim();
					if (!existingSec.startsWith('zpq1_sec_')) {
						throw new Error(t('invalidEmergencyKey', 'Please paste a valid Emergency Private Key starting with zpq1_sec_'));
					}
					const seed32 = window.ZubQuant.fromBase64Url(existingSec.slice('zpq1_sec_'.length));
					kp = window.ZubQuant.generateKeyPair(seed32);
				} else {
					kp = window.ZubQuant.generateKeyPair();
				}

				const locked = airgapOnly ? '' : await window.ZubQuant.protectPrivateKey(kp.privateKey, pass1);
				pubInput.value = kp.publicKey;
				document.getElementById('zq-wiz-locked-key').value = locked;

				// Short-lived hand-off (2 minutes) so the safe is unlocked after the redirect.
				memoryPrivKey = kp.privateKey;
				storeKeyForWizardHandoff(kp.privateKey);

				// Auto-download Emergency Recovery Kit (.txt) if checked or if Strict Air-Gapped Mode is enabled
				const downloadKit = document.getElementById('zq-wiz-download-kit');
				if ((downloadKit && downloadKit.checked) || airgapOnly) {
					downloadRecoveryKitFile(kp.privateKey, kp.publicKey);
				}

				wizForm.submit();
			} catch (err) {
				btn.disabled = false;
				btn.textContent = t('wizardActivate', '🛡️ Activate Quantum Protection Now (Recommended)');
				window.alert(fmt(t('setupError', 'Setup error: %s'), err.message));
			}
		});
	}

	// Only Pro file drop-box entries may offer a decrypted file download.
	function isFileDropSource(source) {
		if (typeof source !== 'string') return false;
		// Only the ZubQuant Pro encrypted file drop-box stores files; public-form entries never offer downloads.
		return source === 'encrypted_file_drop';
	}

	function sanitizeDownloadName(name) {
		const clean = String(name).replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 100);
		return /[A-Za-z0-9]/.test(clean) ? clean : 'zubquant-file.bin';
	}

	// 2. Helper to format decrypted JSON into compact, collapsible HTML cards
	function renderFriendlyPayload(container, rawText, source) {
		try {
			const parsed = JSON.parse(rawText);
			if (parsed && typeof parsed === 'object') {
				const entries = Object.entries(parsed);
				const details = document.createElement('details');
				details.className = 'zq-decrypted-card';

				const summary = document.createElement('summary');
				const previewSpan = document.createElement('span');
				previewSpan.className = 'zq-decrypted-preview';

				const snippetParts = entries
					.filter(function ([k]) { return k !== '_file_base64'; })
					.map(function ([k, v]) {
						const valStr = typeof v === 'object' ? JSON.stringify(v) : String(v);
						return k + ': ' + valStr;
					});
				previewSpan.textContent = '🔓 ' + snippetParts.join(' · ');

				const badgeSpan = document.createElement('span');
				badgeSpan.className = 'zq-decrypted-toggle';
				badgeSpan.textContent = t('viewMessage', 'View Message ▾');

				summary.appendChild(previewSpan);
				summary.appendChild(badgeSpan);

				const body = document.createElement('div');
				body.className = 'zq-decrypted-body';

				for (const [k, v] of entries) {
					if (k === '_file_base64') continue;
					const row = document.createElement('div');
					row.className = 'zq-decrypted-row';
					const strong = document.createElement('strong');
					strong.textContent = k + ':';
					const val = document.createElement('span');
					val.textContent = typeof v === 'object' ? JSON.stringify(v) : String(v);
					row.appendChild(strong);
					row.appendChild(val);
					body.appendChild(row);
				}

				if (parsed._file_base64 && parsed.FileName && isFileDropSource(source)) {
					const safeName = sanitizeDownloadName(parsed.FileName);
					const dlWrap = document.createElement('div');
					dlWrap.style.marginTop = '8px';
					const dlBtn = document.createElement('button');
					dlBtn.type = 'button';
					dlBtn.className = 'button button-primary button-small';
					dlBtn.textContent = fmt(t('downloadFile', '⬇️ Download Decrypted File (%s)'), safeName);
					dlBtn.addEventListener('click', function () {
						const byteChars = atob(parsed._file_base64);
						const byteNumbers = new Array(byteChars.length);
						for (let i = 0; i < byteChars.length; i++) {
							byteNumbers[i] = byteChars.charCodeAt(i);
						}
						const blob = new Blob([new Uint8Array(byteNumbers)], { type: 'application/octet-stream' });
						const a = document.createElement('a');
						a.href = URL.createObjectURL(blob);
						a.download = safeName;
						document.body.appendChild(a);
						a.click();
						document.body.removeChild(a);
					});
					dlWrap.appendChild(dlBtn);
					body.appendChild(dlWrap);
				}

				details.addEventListener('toggle', function () {
					badgeSpan.textContent = details.open ? t('hideMessage', 'Hide ▴') : t('viewMessage', 'View Message ▾');
				});

				details.appendChild(summary);
				details.appendChild(body);
				container.innerHTML = '';
				container.appendChild(details);
				return;
			}
		} catch (_) {}
		container.textContent = '🔓 ' + rawText;
	}

	async function unlockTableWithPrivateKey(privKey) {
		const cells = document.querySelectorAll('.zq-envelope-cell');
		for (const cell of cells) {
			const env = cell.getAttribute('data-envelope');
			try {
				const plain = await window.ZubQuant.open(env, privKey);
				renderFriendlyPayload(cell, plain, cell.getAttribute('data-zq-source') || '');
			} catch (_) {
				cell.textContent = t('sealedPrevious', '🔒 Sealed with a previous keypair');
			}
		}
		const statusLabel = document.getElementById('zq-safe-status-label');
		if (statusLabel) {
			statusLabel.textContent = '';
			const unlockedStrong = document.createElement('strong');
			unlockedStrong.style.color = '#007017';
			unlockedStrong.textContent = t('safeUnlocked', '🔓 Safe Unlocked');
			const unlockedNote = document.createElement('span');
			unlockedNote.style.cssText = 'color:#646970;font-size:13px;margin-left:6px;';
			unlockedNote.textContent = t('decryptedLocally', 'Messages decrypted locally in your browser.');
			statusLabel.appendChild(unlockedStrong);
			statusLabel.appendChild(document.createTextNode(' '));
			statusLabel.appendChild(unlockedNote);
		}
		const lockBtn = document.getElementById('zq-lock-now-btn');
		if (lockBtn) lockBtn.style.display = 'inline-block';
		const exportRecBtn = document.getElementById('zq-export-recovery-btn');
		if (exportRecBtn) {
			exportRecBtn.style.display = 'inline-block';
			exportRecBtn.onclick = function () {
				const pubEl = document.getElementById('zq-public-key-ref') || document.getElementById('zq-public-key');
				downloadRecoveryKitFile(privKey, pubEl ? pubEl.value : '');
			};
		}
	}

	// 3. Auto-unlock from sessionStorage (opt-in "keep unlocked", or the 2-minute wizard hand-off).
	const savedSessionKey = readStoredKey();
	if (savedSessionKey) {
		let wasHandoff = false;
		try { wasHandoff = sessionStorage.getItem(SESSION_EXPIRY_KEY) !== null; } catch (_) {}
		if (wasHandoff) {
			// Wizard hand-off is single-use: move the key into memory and drop the stored copy.
			clearStoredKey();
		}
		memoryPrivKey = savedSessionKey;
		if (document.querySelector('.zq-envelope-cell')) {
			unlockTableWithPrivateKey(savedSessionKey).catch(() => {
				memoryPrivKey = null;
				clearStoredKey();
			});
		}
	}

	// 4. Manual Unlock Button
	const decryptBtn = document.getElementById('zq-decrypt-all-btn');
	if (decryptBtn) {
		decryptBtn.addEventListener('click', async function () {
			if (!window.ZubQuant) return;
			const inputVal = document.getElementById('zq-unlock-passphrase').value.trim();
			const lockedVaultEl = document.getElementById('zq-locked-private-key-ref') || document.getElementById('zq-locked-private-key');
			const lockedVault = lockedVaultEl ? lockedVaultEl.value.trim() : '';
			if (!inputVal) {
				window.alert(t('enterPassword', 'Please enter your Master Safe Password (or paste your Emergency Private Key).'));
				return;
			}
			let privKey = inputVal;
			try {
				if (!privKey.startsWith('zpq1_sec_')) {
					try {
						privKey = await window.ZubQuant.unlockPrivateKey(lockedVault, inputVal);
					} catch (primaryErr) {
						let unlockedByTeam = false;
						if (Array.isArray(window.zubquantProTeamEnvelopes)) {
							for (const env of window.zubquantProTeamEnvelopes) {
								try {
									privKey = await window.ZubQuant.unlockPrivateKey(env, inputVal);
									unlockedByTeam = true;
									break;
								} catch (teamErr) {
									// Try next envelope
								}
							}
						}
						if (!unlockedByTeam) {
							throw primaryErr;
						}
					}
				}
				await unlockTableWithPrivateKey(privKey);
				memoryPrivKey = privKey;
				if (keepUnlockedChecked()) {
					storeKeyForSession(privKey);
				}
				document.getElementById('zq-unlock-passphrase').value = '';
			} catch (err) {
				window.alert(t('unlockFailed', 'Could not unlock safe. Please check your Master Password or use your Emergency Recovery Kit.'));
			}
		});
	}

	// 5. Lock Safe Button
	const lockBtn = document.getElementById('zq-lock-now-btn');
	if (lockBtn) {
		lockBtn.addEventListener('click', function () {
			memoryPrivKey = null;
			clearStoredKey();
			window.location.reload();
		});
	}

	// 6. Verify Audit Log Signatures Button
	const verifyAuditBtn = document.getElementById('zq-verify-audit-btn');
	if (verifyAuditBtn) {
		verifyAuditBtn.addEventListener('click', function () {
			if (!window.ZubQuant) return;
			const verifyKeyEl = document.getElementById('zq-audit-verify-key-ref') || document.getElementById('zq-audit-verify-key');
			const verifyKey = verifyKeyEl ? verifyKeyEl.value.trim() : '';
			const cells = document.querySelectorAll('.zq-audit-cell');
			for (const cell of cells) {
				const token = cell.getAttribute('data-token');
				const res = window.ZubQuant.verify(token, verifyKey);
				if (res.valid) {
					cell.textContent = t('verifyValid', '✅ VALID ML-DSA-65: ') + res.payload;
					cell.style.color = '#007017';
				} else if (res.legacy) {
					cell.textContent = t('verifyLegacy', '⚠️ LEGACY SIGNATURE (ZubQuant 1.0.3 or earlier, retired scheme): cannot be verified');
					cell.style.color = '#996800';
				} else {
					cell.textContent = t('verifyInvalid', '❌ TAMPERED / INVALID SIGNATURE');
					cell.style.color = '#d63638';
				}
			}
		});
	}

	// 7. Click-to-copy shortcode badges
	document.querySelectorAll('[data-zq-copy]').forEach(function (badge) {
		badge.addEventListener('click', function () {
			const code = badge.getAttribute('data-zq-copy');
			const hint = badge.querySelector('.zq-shortcode-badge__hint');
			if (navigator.clipboard && code) {
				navigator.clipboard.writeText(code);
				if (hint) {
					const orig = hint.textContent;
					hint.textContent = t('copied', '✓ Copied!');
					hint.style.background = '#16a34a';
					setTimeout(function () {
						hint.textContent = orig;
						hint.style.background = '#2563eb';
					}, 1800);
				}
			}
		});
	});

	// 8. Toggle Secret Note / API Key Drawer
	const toggleSecretBtn = document.getElementById('zq-toggle-secret-form-btn');
	const cancelSecretBtn = document.getElementById('zq-cancel-secret-form-btn');
	const secretDrawer = document.getElementById('zq-secret-form-drawer');
	if (toggleSecretBtn && secretDrawer) {
		toggleSecretBtn.addEventListener('click', function () {
			secretDrawer.style.display = secretDrawer.style.display === 'none' ? 'block' : 'none';
		});
	}
	if (cancelSecretBtn && secretDrawer) {
		cancelSecretBtn.addEventListener('click', function () {
			secretDrawer.style.display = 'none';
		});
	}

	// 9. Instant Live Search across Vault Rows (matches ID, Source, Subject, and Decrypted Message Content)
	const vaultSearchInput = document.getElementById('zq-vault-search');
	if (vaultSearchInput) {
		vaultSearchInput.addEventListener('input', function () {
			const query = vaultSearchInput.value.trim().toLowerCase();
			const rows = document.querySelectorAll('.zq-vault-row');
			rows.forEach(function (row) {
				if (!query) {
					row.style.display = '';
					return;
				}
				const text = (row.textContent || '').toLowerCase();
				row.style.display = text.includes(query) ? '' : 'none';
			});
		});
	}

	// 10. Bulk Select & Bulk Delete Checkboxes
	const selectAllBox = document.getElementById('zq-select-all-rows');
	const rowCheckboxes = document.querySelectorAll('.zq-row-checkbox');
	const bulkTriggerBtn = document.getElementById('zq-bulk-delete-trigger-btn');
	const bulkLabel = document.getElementById('zq-bulk-delete-label');
	const bulkForm = document.getElementById('zq-bulk-delete-form');
	const bulkInputsWrap = document.getElementById('zq-bulk-delete-inputs');

	function syncBulkSelectionUI() {
		const checked = Array.from(rowCheckboxes).filter(function (cb) { return cb.checked; });
		if (bulkTriggerBtn && bulkLabel) {
			if (checked.length > 0) {
				bulkTriggerBtn.style.display = 'inline-block';
				bulkLabel.textContent = fmt(t('deleteSelected', 'Delete Selected (%s)'), checked.length);
			} else {
				bulkTriggerBtn.style.display = 'none';
			}
		}
	}

	if (selectAllBox) {
		selectAllBox.addEventListener('change', function () {
			rowCheckboxes.forEach(function (cb) {
				if (cb.closest('tr') && cb.closest('tr').style.display !== 'none') {
					cb.checked = selectAllBox.checked;
				}
			});
			syncBulkSelectionUI();
		});
	}

	rowCheckboxes.forEach(function (cb) {
		cb.addEventListener('change', syncBulkSelectionUI);
	});

	if (bulkTriggerBtn && bulkForm && bulkInputsWrap) {
		bulkTriggerBtn.addEventListener('click', function () {
			const checked = Array.from(rowCheckboxes).filter(function (cb) { return cb.checked; });
			if (checked.length === 0) return;
			if (!window.confirm(fmt(t('confirmBulkDelete', 'Delete %s selected vault entries permanently?'), checked.length))) {
				return;
			}
			bulkInputsWrap.innerHTML = '';
			checked.forEach(function (cb) {
				const inp = document.createElement('input');
				inp.type = 'hidden';
				inp.name = 'zq_entry_ids[]';
				inp.value = cb.value;
				bulkInputsWrap.appendChild(inp);
			});
			bulkForm.submit();
		});
	}
});


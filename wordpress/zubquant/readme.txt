=== ZubQuant — Post-Quantum Encryption & Zero-Knowledge Vault ===
Contributors: zubaer_ahammed
Tags: post-quantum, encryption, security, forms, zero-knowledge
Requires at least: 6.2
Tested up to: 7.1
Requires PHP: 8.1
Stable tag: 1.2.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Post-quantum (ML-KEM-768 + X25519) encryption for form entries, a browser-encrypted contact form and an ML-DSA-65 signed security audit log.

== Description ==

**ZubQuant** encrypts confidential form submissions with post-quantum public-key cryptography before they are stored, so your database only holds sealed capsules that you open in your own browser.

The server stores only your **public (locking) key** and your **private key locked with your Master Safe Password**. Your Master Password never leaves your browser. Someone who copies your database and `wp-config.php` still needs your Master Password or your offline **Emergency Recovery Key** to open the entries ZubQuant sealed.

= Features =

* **Post-quantum encryption:** the hybrid X-Wing KEM (an IETF draft combining `ML-KEM-768` from NIST FIPS 203 with `X25519`), HKDF-SHA256 and `AES-256-GCM`. Classical X25519 still protects your data if one of the two ever fails.
* **Browser-encrypted contact form:** the `[zubquant_secure_form]` shortcode encrypts the visitor's name, subject and message in their browser, so your server only ever receives the sealed capsule. Plain text is never accepted. The form needs JavaScript, has size limits, a rate limit and a honeypot.
* **Copies of existing form submissions:** a sealed copy of each new submission from **Contact Form 7**, **WPForms**, **Elementor Pro Forms**, **Ninja Forms** and **Fluent Forms** is stored in the vault. These are encrypted on your server right after submission, so the server briefly handles the plain text, and the form plugin may still keep its own copy or send it by email.
* **In-browser decryption:** unlock the vault with your Master Password; entries are decrypted locally with WebCrypto.
* **Admin secret notes:** store API keys, recovery codes and notes as sealed entries, with an encrypted JSON backup export.
* **Signed security audit log:** administrator logins, failed logins, new users, role changes and plugin (de)activations are hash-chained (`SHA3-256`) and signed with `ML-DSA-65` (NIST FIPS 204), and can be verified in your browser. Signatures make edits to existing rows detectable. Failed logins are rate-limited in the log, and the log keeps the newest 20,000 rows.
* **Password Seal:** a signed fingerprint of each account's WordPress password hash. If a hash is changed outside WordPress (for example by a direct database edit), ZubQuant records a signed alert. The seal never changes WordPress passwords and never blocks a login.
* **Setup wizard:** choose a Master Safe Password and download your Emergency Recovery Kit.

ZubQuant stays passive after activation: nothing changes for your forms or logins until you complete the setup wizard.

The cryptography is an open implementation of the NIST algorithms, tested against reference vectors. It is not a CMVP (FIPS 140) validated module.

= Requirements =

* PHP 8.1 or later, 64-bit
* PHP extensions: sodium (X25519), openssl (AES-256-GCM) and hash with SHA3 support
* A browser with WebCrypto (all current browsers) to unlock the vault and to send the encrypted contact form

If something is missing, ZubQuant does not activate and shows which requirement is not met.

== Installation ==

1. Go to **Plugins → Add New**, search for **ZubQuant**, then click **Install Now** and **Activate**.
2. Open **ZubQuant Safe** in the admin menu.
3. Choose a Master Safe Password (at least 12 characters) and click **Activate Quantum Protection Now**.
4. Store the **Emergency Recovery Kit** (`zubquant-recovery-kit.txt`) somewhere safe, such as a password manager or an offline drive.
5. Optional: add `[zubquant_secure_form]` to a page.

== Frequently Asked Questions ==

= Why use post-quantum encryption today? =
Encrypted data copied today could be decrypted later if large quantum computers break the classical algorithms (RSA, elliptic curves) that protect it ("harvest now, decrypt later"). ZubQuant combines ML-KEM-768 with classical X25519 so data stays protected if either algorithm holds.

= Does this slow down my website? =
Normal page views are not affected. Sealing a form submission takes a few milliseconds on the server, and decryption happens in your browser when you open the vault.

= What happens if I forget my Master Safe Password? =
It cannot be reset from the server. Paste the Emergency Recovery Key (`zpq1_sec_...`) from your recovery kit into the Unlock box instead.

= Can the Password Seal lock anyone out? =
No. WordPress alone decides whether a password is correct. The seal only records a signed alert when a password hash changes outside WordPress, then re-seals the account.

= What happens if I deactivate or delete ZubQuant? =
Logins and passwords are unaffected. Deleting ZubQuant removes its settings, keys, password seals and its sample page. The vault and audit log tables are kept unless you tick "Also delete the vault and audit log tables" under **Guide & Key Settings**; kept entries can still be opened with your Emergency Recovery Key.

= Does ZubQuant contact external servers? =
No. All cryptography runs on your server and in your browser.

== Screenshots ==

1. Setup wizard: choose a Master Safe Password and create your keys.
2. Guide: how ZubQuant protects stored data.
3. Setup complete, with the Emergency Recovery Kit download.
4. Vault & Messages inbox, decrypted in the browser.
5. Password Seal overview.

== Changelog ==

= 1.2.0 =
* Password Seal replaces the Password Shield: it never blocks logins (WordPress alone checks passwords), records a signed alert when a password hash changes outside WordPress, and keeps seals per site on multisite.
* ZubQuant stays passive until the setup wizard is completed.
* The secure contact form accepts only browser-encrypted messages (including the subject), with size limits, a rate limit, a honeypot and visible error messages.
* Public keys are validated before saving, and a form submission can no longer fail because of ZubQuant.
* Failed-login audit entries are rate-limited and the audit log keeps the newest 20,000 rows.
* Faster admin pages on sites with many users; database tables are only checked on activation and updates.
* Uninstall removes all settings, keys, seals, transients and the sample page on every site; tables are removed only when you opt in.
* The sample page is created as a draft. The Pro page is now a plain information page.
* All admin texts are translatable, and the decrypted private key is kept in memory unless you choose "Keep unlocked".

= 1.1.0 =
* Security: replaced the custom ML-DSA-65 signature code with a full NIST FIPS 204 ML-DSA-65 implementation (1952-byte public keys, 3309-byte signatures, hedged signing). The earlier signatures exposed enough information to recover the signing key, so audit-log and password-shield signatures could be forged by anyone who obtained one signature.
* Checked byte-for-byte against OpenSSL reference values for key generation, signing and verification, including malformed signatures.
* On upgrade, ZubQuant creates a new signing key, adds a signed `audit_key_rotated` checkpoint to the audit log, and marks older audit entries as legacy instead of tampered. Password shields are re-signed at each user's next login.
* Signed tokens now use the `zpq1.ml-dsa-65.` format with `zpq1_mldsa_sig_` / `zpq1_mldsa_vfy_` keys. Tokens and keys from 1.0.3 and earlier are rejected.

= 1.0.3 =
* Made activation lightweight: it now only creates the database tables and the plugin's HMAC secret. ML-DSA-65 audit signing keys are generated on the first visit to the ZubQuant screen instead of during activation, and ZubQuant no longer signs an audit entry for its own activation.
* Stored a fingerprint of the validated signing key pair so normal requests no longer re-derive the key pair.
* Made ML-DSA-65 polynomial multiplication about 3x faster (identical output).

= 1.0.2 =
* Hardened Quantum Password Shield lifecycle: cleared shield metadata on uninstall, password/login changes (`wp_set_password`, `wp_update_user`, `wp_insert_user`), and key recovery; enforced ML-DSA-65 signature binding to user ID, login, and hash.
* Added runtime cryptographic prerequisite checks (64-bit PHP, Sodium X25519, OpenSSL AES-256-GCM, SHA3) and guarded audit logging during installation and temporary-site checks.
* Fixed PHP 8.1+ deprecation notices on hidden submenu registration and invalid SVG height attributes.

= 1.0.1 =
* Enqueued all admin and frontend CSS/JS assets via `wp_enqueue_style()` and `wp_enqueue_script()`.
* Replaced `wp_salt()` with a dedicated plugin-generated 256-bit HMAC secret in `wp_options`.
* Updated contributor username in `readme.txt` and hardened key rotation handling in the admin vault.

= 1.0.0 =
* Initial public release on WordPress.org.
* NIST FIPS 203 (ML-KEM-768) and IETF Hybrid X-Wing (X25519 + AES-256-GCM) post-quantum encapsulation.
* NIST FIPS 204 (ML-DSA-65) post-quantum digital signatures for intrusion audit logs and password seals.
* Built-in WordPress Password & Login Quantum Shield (NIST SHA3-512 + Argon2id 64MB memory-hard hashing).
* Automatic drop-box encapsulation for Contact Form 7, WPForms, Elementor Forms, Ninja Forms, and Fluent Forms.
* Standalone browser-encrypted form shortcode: `[zubquant_secure_form]`.
* Zero-Knowledge in-browser client decryption with high-capacity paginated inbox and search.
* 60-Second Guided Setup Wizard with automated Emergency Recovery Kit generation.

== Upgrade Notice ==

= 1.2.0 =
The Password Shield is replaced by the Password Seal, which never blocks logins. Data from the old shield is removed automatically.

= 1.1.0 =
Security fix: switches audit-log and password-shield signatures to standard FIPS 204 ML-DSA-65. A new signing key is created automatically; older audit entries are shown as legacy and password shields are re-signed at next login.

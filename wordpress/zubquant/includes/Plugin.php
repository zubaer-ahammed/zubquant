<?php
/**
 * Main ZubQuant WordPress Plugin Controller.
 *
 * Features a beginner-friendly 1-Click Guided Onboarding Wizard ("Simple Mode")
 * alongside an expandable "Advanced & Auditor Mode" for technical users.
 *
 * @package ZubQuantWP
 */

declare(strict_types=1);

namespace ZubQuantWP;

use Zubaer\ZubQuant\ZubQuant;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Plugin {

	/** Largest browser-sealed envelope the public form accepts (about 24 KB of text). */
	private const MAX_CLIENT_ENVELOPE_BYTES = 40960;

	/** Most messages one visitor (IP fingerprint) may send through the public form per hour. */
	private const MAX_FORM_SUBMISSIONS_PER_HOUR = 10;

	/** Failed-login audit rows per IP fingerprint per 10 minutes; further attempts are counted, not signed. */
	private const MAX_FAILED_LOGIN_ROWS = 3;

	/** Audit rows kept; older rows are pruned with a signed checkpoint. */
	private const MAX_AUDIT_ROWS = 20000;

	private static ?self $instance = null;

	/**
	 * Cached validated signing key pair for the current request to avoid repeated ML-DSA-65 keygen checks.
	 *
	 * @var array{signingKey: string, verifyKey: string}|null
	 */
	private static ?array $validated_signing_pair = null;

	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Check runtime cryptographic prerequisites required by ZubQuant.
	 *
	 * Returns an empty string when all prerequisites are available, or a plain
	 * English explanation when any requirement is missing. Deliberately avoids
	 * calling translation functions so it is safe to run before `init`.
	 */
	public static function requirements_error(): string {
		$missing = array();

		if ( PHP_INT_SIZE < 8 ) {
			$missing[] = '64-bit PHP';
		}

		if ( ! function_exists( 'sodium_crypto_scalarmult_base' ) || ! function_exists( 'sodium_crypto_scalarmult' ) ) {
			$missing[] = 'PHP Sodium X25519 support (sodium_crypto_scalarmult_base and sodium_crypto_scalarmult)';
		}

		$has_aes_gcm = function_exists( 'openssl_encrypt' )
			&& function_exists( 'openssl_decrypt' )
			&& function_exists( 'openssl_get_cipher_methods' )
			&& in_array( 'aes-256-gcm', array_map( 'strtolower', openssl_get_cipher_methods() ), true );
		if ( ! $has_aes_gcm ) {
			$missing[] = 'PHP OpenSSL AES-256-GCM support';
		}

		$algos    = function_exists( 'hash_algos' ) ? hash_algos() : array();
		$has_sha3 = function_exists( 'hash' )
			&& function_exists( 'hash_hmac' )
			&& function_exists( 'hash_hkdf' )
			&& function_exists( 'hash_pbkdf2' )
			&& in_array( 'sha3-256', $algos, true )
			&& in_array( 'sha3-512', $algos, true );
		if ( ! $has_sha3 ) {
			$missing[] = 'PHP Hash SHA3-256/SHA3-512, HMAC, HKDF, and PBKDF2 support';
		}

		if ( empty( $missing ) ) {
			return '';
		}

		return 'ZubQuant requires ' . implode( ', ', $missing ) . '. Please enable these PHP extensions or contact your hosting provider.';
	}

	/**
	 * Render an administrator notice if required cryptographic support becomes unavailable.
	 */
	public function render_requirements_notice(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$error = self::requirements_error();
		if ( '' === $error ) {
			return;
		}
		echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'ZubQuant:', 'zubquant' ) . '</strong> ' . esc_html( $error ) . '</p></div>';
	}

	public static function activate(): void {
		$req_error = self::requirements_error();
		if ( '' !== $req_error ) {
			if ( function_exists( 'deactivate_plugins' ) && defined( 'ZUBQUANT_BASENAME' ) ) {
				deactivate_plugins( ZUBQUANT_BASENAME );
			}
			wp_die(
				esc_html( $req_error ),
				esc_html__( 'ZubQuant Requirements Error', 'zubquant' ),
				array( 'back_link' => true )
			);
		}

		// Activation stays lightweight: create tables and the HMAC secret only.
		// The ML-DSA-65 audit signing keys are generated later, the first time the
		// ZubQuant admin screen is opened or the first audit event is recorded.
		self::ensure_tables();
		if ( self::ensure_hmac_secret() ) {
			self::clear_password_shield_metadata();
		}
		self::remove_legacy_shield_data();

		update_option( 'zubquant_version', ZUBQUANT_VERSION, true );
	}

	/**
	 * Run one-time upgrade work after the plugin files are updated (activation hooks do not run on
	 * updates). Cheap on every other request: one autoloaded option comparison.
	 */
	public static function maybe_upgrade(): void {
		if ( ZUBQUANT_VERSION === get_option( 'zubquant_version' ) ) {
			return;
		}
		self::ensure_tables();
		self::ensure_hmac_secret();
		self::remove_legacy_shield_data();
		update_option( 'zubquant_version', ZUBQUANT_VERSION, true );
	}

	/**
	 * Remove password data left by the ZubQuant 1.0.x Password Shield, which is no longer used.
	 */
	private static function remove_legacy_shield_data(): void {
		foreach ( array( '_zubquant_pqc_pass_hash', '_zubquant_pqc_pass_algo', '_zubquant_pqc_pass_updated', '_zubquant_pqc_pass_sig' ) as $legacy_key ) {
			delete_metadata( 'user', 0, $legacy_key, '', true );
		}
	}

	/**
	 * Create the dedicated 256-bit HMAC secret when it is missing or malformed.
	 *
	 * @return bool True when a new secret was generated.
	 */
	private static function ensure_hmac_secret(): bool {
		if ( self::is_valid_hmac_secret( (string) get_option( 'zubquant_hmac_secret', '' ) ) ) {
			return false;
		}
		update_option( 'zubquant_hmac_secret', bin2hex( random_bytes( 32 ) ), false );
		return true;
	}

	/**
	 * Fingerprint of a validated signing key pair, stored so later requests can skip re-deriving the pair.
	 */
	private static function signing_pair_fingerprint( string $signing_key, string $verify_key ): string {
		return hash( 'sha3-256', $signing_key . '|' . $verify_key );
	}

	/**
	 * Validate that a stored ML-DSA-65 signing key and verification key form a matching pair.
	 */
	private static function is_valid_signing_keypair( string $signing_key, string $verify_key ): bool {
		if ( '' === $signing_key || '' === $verify_key ) {
			return false;
		}
		if ( ! str_starts_with( $signing_key, ZubQuant::SIG_PREFIX ) || ! str_starts_with( $verify_key, ZubQuant::VFY_PREFIX ) ) {
			return false;
		}
		if (
			null !== self::$validated_signing_pair
			&& hash_equals( self::$validated_signing_pair['signingKey'], $signing_key )
			&& hash_equals( self::$validated_signing_pair['verifyKey'], $verify_key )
		) {
			return true;
		}

		$fingerprint = self::signing_pair_fingerprint( $signing_key, $verify_key );
		if ( hash_equals( $fingerprint, (string) get_option( 'zubquant_audit_key_check', '' ) ) ) {
			self::$validated_signing_pair = array(
				'signingKey' => $signing_key,
				'verifyKey'  => $verify_key,
			);
			return true;
		}

		try {
			$seed = ZubQuant::fromBase64Url( substr( $signing_key, strlen( ZubQuant::SIG_PREFIX ) ) );
			if ( 32 !== strlen( $seed ) ) {
				return false;
			}
			$derived = ZubQuant::generateSigningKeyPair( $seed );
			$valid   = hash_equals( $derived['verifyKey'], $verify_key )
				&& hash_equals( $derived['signingKey'], $signing_key );
			if ( $valid ) {
				self::$validated_signing_pair = array(
					'signingKey' => $signing_key,
					'verifyKey'  => $verify_key,
				);
				update_option( 'zubquant_audit_key_check', $fingerprint, false );
			}
			return $valid;
		} catch ( \Throwable $e ) {
			return false;
		}
	}

	/**
	 * Validate the stored 256-bit hex HMAC secret.
	 */
	private static function is_valid_hmac_secret( string $secret ): bool {
		return strlen( $secret ) >= 64 && ctype_xdigit( $secret );
	}

	/**
	 * Ensure valid, matching ML-DSA-65 signing keys and a valid 256-bit HMAC secret exist.
	 *
	 * Whenever missing, empty, malformed, or mismatched key material is replaced,
	 * dependent password-shield metadata is cleared so protected users are never locked out.
	 *
	 * @return array{signingKey: string, verifyKey: string, hmacSecret: string, rotated: bool}
	 */
	public static function ensure_crypto_keys(): array {
		$signing_key = (string) get_option( 'zubquant_audit_signing_key', '' );
		$verify_key  = (string) get_option( 'zubquant_audit_verify_key', '' );
		$hmac_secret = (string) get_option( 'zubquant_hmac_secret', '' );
		$rotated     = false;

		if ( ! self::is_valid_signing_keypair( $signing_key, $verify_key ) ) {
			$previous_verify_key = $verify_key;
			$had_previous_key    = '' !== $signing_key || '' !== $verify_key;
			$sig_keys            = ZubQuant::generateSigningKeyPair();
			$verify_key          = $sig_keys['verifyKey'];
			$signing_key         = $sig_keys['signingKey'];
			update_option( 'zubquant_audit_verify_key', $verify_key, false );
			update_option( 'zubquant_audit_signing_key', $signing_key, false );
			update_option( 'zubquant_audit_key_check', self::signing_pair_fingerprint( $signing_key, $verify_key ), false );
			self::$validated_signing_pair = array(
				'signingKey' => $signing_key,
				'verifyKey'  => $verify_key,
			);
			$rotated = true;

			if ( $had_previous_key ) {
				// Leave a signed checkpoint so the audit log shows where the old key ends. Rows signed
				// by the pre-FIPS 204 scheme (ZubQuant 1.0.3 and earlier) stay in the log as legacy rows.
				self::append_signed_audit_row(
					'audit_key_rotated',
					0,
					array(
						'reason'                  => str_starts_with( $previous_verify_key, ZubQuant::LEGACY_VFY_PREFIX ) ? 'pre_fips204_scheme_retired' : 'invalid_or_mismatched_key',
						'previous_verify_key_sha3' => hash( 'sha3-256', $previous_verify_key ),
						'legacy_signed_rows'      => self::count_legacy_audit_rows(),
					),
					$signing_key
				);
			}
		}

		if ( self::ensure_hmac_secret() ) {
			$hmac_secret = (string) get_option( 'zubquant_hmac_secret', '' );
			$rotated     = true;
		}

		if ( $rotated ) {
			self::clear_password_shield_metadata();
		}

		return array(
			'signingKey' => $signing_key,
			'verifyKey'  => $verify_key,
			'hmacSecret' => $hmac_secret,
			'rotated'    => $rotated,
		);
	}

	/**
	 * Remove every password seal on this site (used when the signing key or HMAC secret changes,
	 * because old seals can no longer be verified). Also removes metadata from ZubQuant 1.0.x.
	 */
	public static function clear_password_shield_metadata(): void {
		delete_metadata( 'user', 0, self::seal_meta_key(), '', true );
		foreach ( array( '_zubquant_pqc_pass_hash', '_zubquant_pqc_pass_algo', '_zubquant_pqc_pass_updated', '_zubquant_pqc_pass_sig' ) as $legacy_key ) {
			delete_metadata( 'user', 0, $legacy_key, '', true );
		}
	}

	/**
	 * Retrieve or recover the plugin's dedicated 256-bit HMAC secret.
	 */
	private function get_hmac_secret(): string {
		return self::ensure_crypto_keys()['hmacSecret'];
	}

	public static function ensure_tables(): void {
		global $wpdb;
		$charset_collate = $wpdb->get_charset_collate();
		$vault_table     = $wpdb->prefix . 'zubquant_vault';
		$audit_table     = $wpdb->prefix . 'zubquant_audit_log';

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$sql_vault = "CREATE TABLE {$vault_table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			source varchar(100) NOT NULL DEFAULT 'secure_form',
			subject varchar(255) NOT NULL DEFAULT '',
			sealed_envelope longtext NOT NULL,
			created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY  (id),
			KEY source (source)
		) {$charset_collate};";

		$sql_audit = "CREATE TABLE {$audit_table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			event_type varchar(100) NOT NULL,
			actor_id bigint(20) unsigned NOT NULL DEFAULT 0,
			prev_hash varchar(128) NOT NULL DEFAULT '',
			signed_token longtext NOT NULL,
			created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY  (id),
			KEY event_type (event_type)
		) {$charset_collate};";

		dbDelta( $sql_vault );
		dbDelta( $sql_audit );
	}

	public function boot(): void {
		if ( '' !== self::requirements_error() ) {
			add_action( 'admin_notices', array( $this, 'render_requirements_notice' ) );
			return;
		}

		add_action( 'init', array( self::class, 'maybe_upgrade' ), 1 );
		add_action( 'admin_menu', array( $this, 'register_admin_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_admin_assets' ) );
		add_action( 'admin_post_zubquant_save_keys', array( $this, 'handle_save_keys' ) );
		add_action( 'admin_post_zubquant_seed_demo', array( $this, 'handle_seed_demo' ) );
		add_action( 'admin_post_zubquant_add_secret', array( $this, 'handle_add_secret' ) );
		add_action( 'admin_post_zubquant_export_vault', array( $this, 'handle_export_vault' ) );
		add_action( 'admin_post_zubquant_upgrade_my_password', array( $this, 'handle_upgrade_my_password' ) );
		add_action( 'admin_post_zubquant_delete_entry', array( $this, 'handle_delete_entry' ) );
		add_action( 'admin_post_zubquant_bulk_delete_entries', array( $this, 'handle_bulk_delete_entries' ) );
		add_action( 'admin_post_zubquant_clear_demos', array( $this, 'handle_clear_demos' ) );
		add_shortcode( 'zubquant_secure_form', array( $this, 'render_secure_form_shortcode' ) );
		add_action( 'init', array( $this, 'handle_frontend_form_submission' ) );

		// 1. Automatic Zero-Knowledge Form Protection Hooks (CF7, WPForms, Elementor, Ninja Forms, Fluent Forms)
		add_action( 'wpcf7_before_send_mail', array( $this, 'capture_cf7_submission' ), 10, 1 );
		add_action( 'wpforms_process_complete', array( $this, 'capture_wpforms_submission' ), 10, 4 );
		add_action( 'elementor_pro/forms/new_record', array( $this, 'capture_elementor_submission' ), 10, 2 );
		add_action( 'ninja_forms_after_submission', array( $this, 'capture_ninja_forms_submission' ), 10, 1 );
		add_action( 'fluentform/submission_inserted', array( $this, 'capture_fluent_forms_submission' ), 10, 3 );

		// Login, password and audit hooks only run once the admin has completed the setup wizard,
		// so a freshly activated ZubQuant never changes how anyone logs in.
		if ( self::is_password_seal_active() ) {
			// 2. Password Seal: ML-DSA-65 signed fingerprint of each WordPress password hash. It never
			// blocks a login; it only detects and logs password-hash changes made outside WordPress.
			add_action( 'wp_login', array( $this, 'check_password_seal_on_login' ), 20, 2 );
			add_action( 'after_password_reset', array( $this, 'reseal_after_password_reset' ), 10, 2 );
			add_action( 'wp_set_password', array( $this, 'reseal_after_password_set' ), 10, 2 );
			add_action( 'profile_update', array( $this, 'reseal_after_profile_update' ), 10, 2 );

			// 3. Signed security audit log (NIST FIPS 204 ML-DSA-65 + SHA3-256 hash chain).
			add_action( 'wp_login', array( $this, 'log_user_login' ), 10, 2 );
			add_action( 'wp_login_failed', array( $this, 'log_login_failed' ), 10, 1 );
			add_action( 'user_register', array( $this, 'log_user_registered' ), 10, 1 );
			add_action( 'set_user_role', array( $this, 'log_user_role_changed' ), 10, 3 );
			add_action( 'activated_plugin', array( $this, 'log_plugin_activated' ), 10, 1 );
			add_action( 'deactivated_plugin', array( $this, 'log_plugin_deactivated' ), 10, 1 );
		} elseif ( is_multisite() ) {
			// Not set up on this site yet, but other sites in the network may hold seals for these users:
			// clear them after a legitimate password change so they re-seal without a false alert.
			$clear = static function ( $user ): void {
				self::clear_other_site_seals( $user instanceof \WP_User ? (int) $user->ID : (int) $user );
			};
			add_action( 'wp_set_password', static fn( $password, $user_id ) => $clear( $user_id ), 10, 2 );
			add_action( 'after_password_reset', static fn( $user ) => $clear( $user ), 10, 1 );
			add_action(
				'profile_update',
				static function ( $user_id, $old_user_data = null ) use ( $clear ): void {
					$updated = get_userdata( (int) $user_id );
					if ( $old_user_data instanceof \WP_User && $updated instanceof \WP_User && (string) $old_user_data->user_pass !== (string) $updated->user_pass ) {
						$clear( (int) $user_id );
					}
				},
				10,
				2
			);
		}

		/**
		 * Fires once ZubQuant Free has booted so ZubQuant Pro can attach integrations.
		 *
		 * @param Plugin $this Plugin instance.
		 */
		do_action( 'zubquant_booted', $this );
	}

	public function is_pro_licensed(): bool {
		return (bool) apply_filters( 'zubquant_pro_is_licensed', false );
	}

	/**
	 * Store a Zero-Knowledge Quantum-Sealed payload in wp_zubquant_vault using only the site's Public Key.
	 *
	 * @param string               $source  Integration source (e.g. 'secure_form', 'ninja_forms', 'elementor', 'woocommerce').
	 * @param string               $subject Human-readable label/title.
	 * @param array<string, mixed> $payload Sensitive fields to seal with X-Wing (ML-KEM-768 + X25519 + AES-256-GCM).
	 */
	public function store_vault_entry( string $source, string $subject, array $payload ): int {
		if ( '' !== self::requirements_error() ) {
			return 0;
		}

		global $wpdb;
		$public_key = (string) get_option( 'zubquant_public_key', '' );
		if ( '' === $public_key ) {
			return 0;
		}

		// Nothing to protect: never store empty entries (e.g. a form plugin passing no fields).
		if ( array() === array_filter( $payload, static fn( $value ) => '' !== trim( is_scalar( $value ) ? (string) $value : (string) wp_json_encode( $value ) ) ) ) {
			return 0;
		}

		try {
			$envelope = ZubQuant::seal( $payload, $public_key );
		} catch ( \Throwable $e ) {
			// Never break the host form plugin's submission because of ZubQuant.
			return 0;
		}
		$table = $wpdb->prefix . 'zubquant_vault';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->insert(
			$table,
			array(
				'source'          => sanitize_key( $source ),
				'subject'         => sanitize_text_field( $subject ),
				'sealed_envelope' => $envelope,
				'created_at'      => current_time( 'mysql', true ),
			),
			array( '%s', '%s', '%s', '%s' )
		);

		return (int) $wpdb->insert_id;
	}

	/**
	 * Whether a string is a complete ZubQuant X-Wing public key (zpq1_pub_ + 1216 bytes).
	 */
	public static function is_valid_public_key( string $public_key ): bool {
		if ( ! str_starts_with( $public_key, ZubQuant::PUB_PREFIX ) || strlen( $public_key ) > 2048 ) {
			return false;
		}
		try {
			return 1216 === strlen( ZubQuant::fromBase64Url( substr( $public_key, strlen( ZubQuant::PUB_PREFIX ) ) ) );
		} catch ( \Throwable $e ) {
			return false;
		}
	}

	/**
	 * Whether a string has the exact shape of a ZPQ1 envelope sealed in the browser and stays within
	 * the size limit for the public form (X-Wing ciphertext 1120 bytes, 12-byte nonce, GCM tag).
	 */
	public static function is_valid_client_envelope( string $envelope ): bool {
		if ( strlen( $envelope ) > self::MAX_CLIENT_ENVELOPE_BYTES ) {
			return false;
		}
		$parts = explode( '.', $envelope );
		if ( 5 !== count( $parts ) || 'zpq1' !== $parts[0] || 'xwing-aes256gcm' !== $parts[1] ) {
			return false;
		}
		try {
			return 1120 === strlen( ZubQuant::fromBase64Url( $parts[2] ) )
				&& 12 === strlen( ZubQuant::fromBase64Url( $parts[3] ) )
				&& strlen( ZubQuant::fromBase64Url( $parts[4] ) ) > 16;
		} catch ( \Throwable $e ) {
			return false;
		}
	}

	/**
	 * Append a hash-chained, ML-DSA-65 post-quantum signed security event to wp_zubquant_audit_log.
	 *
	 * @param string               $event_type Event identifier.
	 * @param array<string, mixed> $details    Event metadata.
	 */
	public function record_quantum_audit_event( string $event_type, array $details ): void {
		if ( wp_installing() || '' !== self::requirements_error() || ! self::audit_table_exists() ) {
			return;
		}

		try {
			$keys = self::ensure_crypto_keys();
			self::append_signed_audit_row( $event_type, get_current_user_id(), $details, $keys['signingKey'] );
		} catch ( \Throwable $e ) {
			// Audit logging runs inside logins and admin actions; a failure here must not break them.
			self::log_hook_error( 'record_quantum_audit_event', $e );
		}
	}

	/**
	 * Whether the audit log table exists.
	 */
	private static function audit_table_exists(): bool {
		global $wpdb;
		static $checked = array();
		$table = $wpdb->prefix . 'zubquant_audit_log';
		if ( ! isset( $checked[ $table ] ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			$checked[ $table ] = $table === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
		}
		return $checked[ $table ];
	}

	/**
	 * Number of audit rows signed by the retired pre-FIPS 204 scheme (zpq1.mldsa65.* tokens).
	 */
	private static function count_legacy_audit_rows(): int {
		if ( ! self::audit_table_exists() ) {
			return 0;
		}
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}zubquant_audit_log WHERE signed_token LIKE %s", $wpdb->esc_like( 'zpq1.' . ZubQuant::LEGACY_SIG_TOKEN_ALG . '.' ) . '%' ) );
	}

	/**
	 * Sign an event with the given key and append it to the hash chain in wp_zubquant_audit_log.
	 *
	 * @param string               $event_type  Event identifier.
	 * @param int                  $actor_id    Acting user ID (0 for the system).
	 * @param array<string, mixed> $details     Event metadata.
	 * @param string               $signing_key ML-DSA-65 signing key.
	 */
	private static function append_signed_audit_row( string $event_type, int $actor_id, array $details, string $signing_key ): void {
		if ( wp_installing() || '' === $signing_key || ! self::audit_table_exists() ) {
			return;
		}

		global $wpdb;
		$table = $wpdb->prefix . 'zubquant_audit_log';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$last_token = (string) $wpdb->get_var( "SELECT signed_token FROM {$wpdb->prefix}zubquant_audit_log ORDER BY id DESC LIMIT 1" );
		$prev_hash  = '' !== $last_token ? hash( 'sha3-256', $last_token ) : str_repeat( '0', 64 );

		$record = array(
			'event'     => $event_type,
			'actor_id'  => $actor_id,
			'prev_hash' => $prev_hash,
			'timestamp' => gmdate( 'c' ),
			'details'   => $details,
		);

		$signed_token = ZubQuant::sign( $record, $signing_key );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->insert(
			$table,
			array(
				'event_type'   => sanitize_key( $event_type ),
				'actor_id'     => $actor_id,
				'prev_hash'    => $prev_hash,
				'signed_token' => $signed_token,
				'created_at'   => current_time( 'mysql', true ),
			),
			array( '%s', '%d', '%s', '%s', '%s' )
		);

		// Retention: keep the newest MAX_AUDIT_ROWS rows. Checked on roughly 1 in 50 inserts.
		$new_id = (int) $wpdb->insert_id;
		if ( $new_id > self::MAX_AUDIT_ROWS && 0 === $new_id % 50 && 'audit_log_pruned' !== $event_type ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
			$pruned = (int) $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}zubquant_audit_log WHERE id <= %d", $new_id - self::MAX_AUDIT_ROWS ) );
			if ( $pruned > 0 ) {
				self::append_signed_audit_row(
					'audit_log_pruned',
					0,
					array(
						'rows_removed'  => $pruned,
						'kept_from_id'  => $new_id - self::MAX_AUDIT_ROWS + 1,
					),
					$signing_key
				);
			}
		}
	}

	/**
	 * Log admin logins. Runs after WordPress accepted the login and must never break it: some SSO and
	 * 2FA plugins fire `wp_login` with only the login name, so the user argument is optional.
	 *
	 * @param mixed $user_login Login name.
	 * @param mixed $user       User object (optional).
	 */
	public function log_user_login( $user_login, $user = null ): void {
		try {
			$user_login = (string) $user_login;
			if ( ! ( $user instanceof \WP_User ) ) {
				$user = get_user_by( 'login', $user_login );
			}
			if ( $user instanceof \WP_User && user_can( $user, 'manage_options' ) ) {
				$this->record_quantum_audit_event(
					'admin_login',
					array( 'user_login' => $user_login, 'user_id' => $user->ID )
				);
			}
		} catch ( \Throwable $e ) {
			self::log_hook_error( 'log_user_login', $e );
		}
	}

	/**
	 * Record an error from a login or password hook without interrupting the request.
	 *
	 * @param string     $where Hook handler name.
	 * @param \Throwable $e     Error.
	 */
	private static function log_hook_error( string $where, \Throwable $e ): void {
		if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
			// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
			error_log( 'ZubQuant ' . $where . ': ' . get_class( $e ) . ': ' . $e->getMessage() );
		}
	}

	public function log_login_failed( $username ): void {
		$ip_hash = $this->visitor_fingerprint();

		// Brute-force protection for the audit log itself: sign at most a few rows per visitor per
		// 10 minutes and count the rest, so failed logins stay cheap and the table cannot be flooded.
		$throttle_key = 'zubquant_lf_' . $ip_hash;
		$seen         = (int) get_transient( $throttle_key );
		set_transient( $throttle_key, $seen + 1, 10 * MINUTE_IN_SECONDS );
		if ( $seen >= self::MAX_FAILED_LOGIN_ROWS ) {
			return;
		}

		$this->record_quantum_audit_event(
			'login_failed',
			array(
				'attempted_user'          => sanitize_user( (string) $username ),
				'ip_fingerprint'          => $ip_hash,
				'attempts_in_last_10_min' => $seen + 1,
			)
		);
	}

	/**
	 * Short keyed fingerprint of the visitor's IP address (the raw IP is never stored).
	 */
	private function visitor_fingerprint(): string {
		$ip_raw = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		return '' !== $ip_raw ? substr( hash_hmac( 'sha3-256', $ip_raw, $this->get_hmac_secret() ), 0, 16 ) : 'unknown';
	}

	public function log_user_registered( int $user_id ): void {
		$user = get_userdata( $user_id );
		$this->record_quantum_audit_event(
			'user_registered',
			array(
				'user_id'    => $user_id,
				'user_login' => $user ? $user->user_login : '',
				'roles'      => $user ? implode( ',', (array) $user->roles ) : '',
			)
		);
	}

	/**
	 * Log user role changes.
	 *
	 * @param int      $user_id   User ID.
	 * @param string   $role      New role.
	 * @param string[] $old_roles Previous roles.
	 */
	public function log_user_role_changed( int $user_id, string $role, array $old_roles ): void {
		$this->record_quantum_audit_event(
			'user_role_changed',
			array(
				'user_id'   => $user_id,
				'new_role'  => $role,
				'old_roles' => implode( ',', $old_roles ),
			)
		);
	}

	public function log_plugin_activated( string $plugin ): void {
		// Never sign anything while ZubQuant itself is being activated; activation must stay fast.
		if ( ZUBQUANT_BASENAME === $plugin ) {
			return;
		}
		$this->record_quantum_audit_event(
			'plugin_activated',
			array( 'plugin' => $plugin )
		);
	}

	public function log_plugin_deactivated( string $plugin ): void {
		$this->record_quantum_audit_event(
			'plugin_deactivated',
			array( 'plugin' => $plugin )
		);
	}

	/**
	 * Auto-capture Contact Form 7 submissions into the Quantum Vault.
	 *
	 * @param object $contact_form WPCF7_ContactForm instance.
	 */
	public function capture_cf7_submission( $contact_form ): void {
		if ( ! class_exists( '\WPCF7_Submission' ) ) {
			return;
		}
		$submission = \WPCF7_Submission::get_instance();
		if ( ! $submission ) {
			return;
		}
		$posted_data = (array) $submission->get_posted_data();
		$cleaned     = array();
		foreach ( $posted_data as $key => $val ) {
			if ( str_starts_with( (string) $key, '_wpcf7' ) ) {
				continue;
			}
			$cleaned[ (string) $key ] = is_array( $val ) ? implode( ', ', $val ) : (string) $val;
		}
		$title = is_object( $contact_form ) && method_exists( $contact_form, 'title' )
			? (string) $contact_form->title()
			: __( 'Contact Form 7 submission', 'zubquant' );
		$this->store_vault_entry( 'contact_form_7', $title, $cleaned );
	}

	/**
	 * Auto-capture WPForms submissions into the Quantum Vault.
	 *
	 * @param array<int|string, mixed> $fields    Sanitized entry field values.
	 * @param array<string, mixed>     $entry     Original $_POST global.
	 * @param array<string, mixed>     $form_data Form settings/data.
	 * @param int                      $entry_id  Entry ID.
	 */
	public function capture_wpforms_submission( $fields, $entry = null, $form_data = array(), $entry_id = 0 ): void {
		unset( $entry, $entry_id );
		$fields    = is_array( $fields ) ? $fields : array();
		$form_data = is_array( $form_data ) ? $form_data : array();
		$cleaned = array();
		foreach ( $fields as $field ) {
			if ( is_array( $field ) && isset( $field['name'], $field['value'] ) ) {
				$cleaned[ (string) $field['name'] ] = (string) $field['value'];
			}
		}
		$title = isset( $form_data['settings']['form_title'] ) ? (string) $form_data['settings']['form_title'] : __( 'WPForms submission', 'zubquant' );
		$this->store_vault_entry( 'wpforms', $title, $cleaned );
	}

	/**
	 * Auto-capture Elementor Forms submissions into the Quantum Vault.
	 *
	 * @param object $record  Elementor form record.
	 * @param object $handler Elementor form handler.
	 */
	public function capture_elementor_submission( $record, $handler = null ): void {
		unset( $handler );
		if ( ! is_object( $record ) || ! method_exists( $record, 'get' ) ) {
			return;
		}
		$raw_fields = $record->get( 'fields' );
		$cleaned    = array();
		if ( is_array( $raw_fields ) ) {
			foreach ( $raw_fields as $id => $field ) {
				$label               = is_array( $field ) && ! empty( $field['title'] ) ? (string) $field['title'] : (string) $id;
				$cleaned[ $label ] = is_array( $field ) && isset( $field['value'] ) ? $field['value'] : $field;
			}
		}
		$form_name = method_exists( $record, 'get_form_settings' ) ? (string) $record->get_form_settings( 'form_name' ) : '';
		$this->store_vault_entry( 'elementor_forms', $form_name ? $form_name : __( 'Elementor form submission', 'zubquant' ), $cleaned );
	}

	/**
	 * Auto-capture Ninja Forms submissions into the Quantum Vault.
	 *
	 * @param array<string, mixed> $form_data Ninja Forms submission payload.
	 */
	public function capture_ninja_forms_submission( $form_data ): void {
		$form_data = is_array( $form_data ) ? $form_data : array();
		$fields  = isset( $form_data['fields'] ) && is_array( $form_data['fields'] ) ? $form_data['fields'] : array();
		$cleaned = array();
		foreach ( $fields as $field ) {
			// Skip buttons, layout and anti-spam fields; they carry no submitted data.
			if ( is_array( $field ) && in_array( (string) ( $field['type'] ?? '' ), array( 'submit', 'html', 'hr', 'recaptcha', 'hcaptcha', 'turnstile', 'spam' ), true ) ) {
				continue;
			}
			if ( is_array( $field ) && isset( $field['key'], $field['value'] ) ) {
				$cleaned[ (string) $field['key'] ] = $field['value'];
			}
		}
		$title = isset( $form_data['settings']['title'] ) ? (string) $form_data['settings']['title'] : __( 'Ninja Forms submission', 'zubquant' );
		$this->store_vault_entry( 'ninja_forms', $title, $cleaned );
	}

	/**
	 * Auto-capture Fluent Forms submissions into the Quantum Vault.
	 *
	 * @param int                  $entry_id  Entry ID.
	 * @param array<string, mixed> $form_data Submitted form data.
	 * @param object               $form      Fluent Form object.
	 */
	public function capture_fluent_forms_submission( $entry_id, $form_data = array(), $form = null ): void {
		$form_data = is_array( $form_data ) ? $form_data : array();
		unset( $entry_id );
		$cleaned = array();
		foreach ( $form_data as $key => $val ) {
			if ( str_starts_with( (string) $key, '_' ) || 'fluentform' === substr( (string) $key, 0, 10 ) ) {
				continue;
			}
			$cleaned[ (string) $key ] = is_array( $val ) ? wp_json_encode( $val ) : (string) $val;
		}
		$title = is_object( $form ) && isset( $form->title ) ? (string) $form->title : __( 'Fluent Forms submission', 'zubquant' );
		$this->store_vault_entry( 'fluent_forms', $title, $cleaned );
	}

	/**
	 * Handle locking an Admin Secret Note / API Key / Credential into the Quantum Vault.
	 */
	public function handle_add_secret(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Unauthorized', 'zubquant' ) );
		}
		check_admin_referer( 'zubquant_add_secret_nonce' );

		$title    = isset( $_POST['zubquant_secret_title'] ) ? sanitize_text_field( wp_unslash( $_POST['zubquant_secret_title'] ) ) : '';
		$category = isset( $_POST['zubquant_secret_category'] ) ? sanitize_key( wp_unslash( $_POST['zubquant_secret_category'] ) ) : 'admin_secret';
		$secret   = isset( $_POST['zubquant_secret_body'] ) ? sanitize_textarea_field( wp_unslash( $_POST['zubquant_secret_body'] ) ) : '';

		if ( '' !== $title && '' !== $secret ) {
			$user = wp_get_current_user();
			$this->store_vault_entry(
				$category ?: 'admin_secret',
				$title,
				array(
					'Category' => strtoupper( str_replace( '_', ' ', $category ) ),
					'Title'    => $title,
					'Secret'   => $secret,
					'SavedBy'  => $user ? $user->user_login : 'admin',
					'Created'  => gmdate( 'Y-m-d H:i:s \U\T\C' ),
				)
			);
			$this->record_quantum_audit_event(
				'admin_secret_sealed',
				array( 'title' => $title, 'category' => $category )
			);
		}

		wp_safe_redirect( admin_url( 'admin.php?page=zubquant-vault&secret_saved=1' ) );
		exit;
	}

	/**
	 * Handle exporting the Quantum-Sealed Vault & Audit Log as an offline JSON backup.
	 */
	public function handle_export_vault(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Unauthorized', 'zubquant' ) );
		}
		check_admin_referer( 'zubquant_export_vault_nonce' );

		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$vault_rows = $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}zubquant_vault ORDER BY id DESC", ARRAY_A );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$audit_rows = $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}zubquant_audit_log ORDER BY id DESC", ARRAY_A );

		$this->record_quantum_audit_event(
			'vault_backup_exported',
			array( 'vault_count' => is_array( $vault_rows ) ? count( $vault_rows ) : 0 )
		);

		$export = array(
			'format'              => 'zubquant-quantum-vault-backup-v1',
			'exported_at'         => gmdate( 'c' ),
			'site_url'            => home_url(),
			'public_key'          => (string) get_option( 'zubquant_public_key', '' ),
			'audit_verify_key'    => (string) get_option( 'zubquant_audit_verify_key', '' ),
			'quantum_vault_items' => $vault_rows ?: array(),
			'signed_audit_log'    => $audit_rows ?: array(),
		);

		nocache_headers();
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="zubquant-vault-backup-' . gmdate( 'Y-m-d' ) . '.json"' );
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON file download (Content-Type application/json), not HTML.
		echo wp_json_encode( $export, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES );
		exit;
	}

	/**
	 * Whether the Password Seal is active. ZubQuant stays passive on a fresh site until the
	 * setup wizard has been completed, so nothing touches logins before the admin opts in.
	 */
	private static function is_password_seal_active(): bool {
		$active = '' !== (string) get_option( 'zubquant_public_key', '' );
		/**
		 * Filters whether ZubQuant seals and checks user password hashes on login.
		 *
		 * @param bool $active Whether the Password Seal is active.
		 */
		return (bool) apply_filters( 'zubquant_password_seal_enabled', $active );
	}

	/**
	 * Per-site user meta key for a user's password seal. Prefixed with the site's table prefix so
	 * every site in a multisite network keeps its own seal (signing keys are per site).
	 */
	private static function seal_meta_key(): string {
		global $wpdb;
		return $wpdb->get_blog_prefix() . 'zubquant_pass_seal';
	}

	/**
	 * Keyed fingerprint of a user's WordPress password hash (never the password itself).
	 */
	private static function password_hash_fingerprint( string $user_pass ): string {
		$secret = (string) get_option( 'zubquant_hmac_secret', '' );
		return hash_hmac( 'sha3-256', $user_pass, $secret . '|zubquant-pass-seal' );
	}

	/**
	 * Seal a user's current WordPress password hash with an ML-DSA-65 signature.
	 *
	 * The seal never replaces or changes wp_users.user_pass: WordPress core alone decides whether a
	 * password is correct, so deactivating, deleting or reinstalling ZubQuant can never lock anyone out.
	 */
	public function seal_user_password( int $user_id, string $trigger ): void {
		try {
			$this->write_password_seal( $user_id, $trigger );
		} catch ( \Throwable $e ) {
			// Fail open: sealing runs during logins and password changes and must never interrupt them.
			self::log_hook_error( 'seal_user_password', $e );
		}
	}

	/**
	 * Sign and store the user's password seal.
	 *
	 * @param int    $user_id User ID.
	 * @param string $trigger What caused the (re)seal.
	 */
	private function write_password_seal( int $user_id, string $trigger ): void {
		if ( $user_id <= 0 || ! self::is_password_seal_active() ) {
			return;
		}
		clean_user_cache( $user_id );
		$user = get_userdata( $user_id );
		if ( ! ( $user instanceof \WP_User ) || '' === (string) $user->user_pass ) {
			return;
		}

		$keys = self::ensure_crypto_keys();
		if ( '' === $keys['signingKey'] ) {
			return;
		}

		$token = ZubQuant::sign(
			array(
				'uid'      => (int) $user->ID,
				'login'    => (string) $user->user_login,
				'pass_fp'  => self::password_hash_fingerprint( (string) $user->user_pass ),
				'sealed'   => gmdate( 'c' ),
				'trigger'  => sanitize_key( $trigger ),
			),
			$keys['signingKey']
		);
		update_user_meta( $user->ID, self::seal_meta_key(), $token );
	}

	/**
	 * Check a user's password seal after WordPress has accepted the login.
	 *
	 * Runs on `wp_login`, so it never blocks or slows down a failed login. If the WordPress password
	 * hash was changed outside WordPress (for example by a direct database edit, or while ZubQuant was
	 * inactive), a signed security alert is written to the audit log and the account is re-sealed.
	 *
	 * @param string   $user_login Login name.
	 * @param \WP_User $user       Logged-in user.
	 */
	public function check_password_seal_on_login( $user_login, $user = null ): void {
		try {
			if ( ! ( $user instanceof \WP_User ) ) {
				$user = get_user_by( 'login', (string) $user_login );
			}
			$this->check_password_seal( $user );
		} catch ( \Throwable $e ) {
			// Fail open: the login already succeeded and must stay that way.
			self::log_hook_error( 'check_password_seal_on_login', $e );
		}
	}

	/**
	 * Compare the user's password hash with their signed seal; alert and re-seal on a mismatch.
	 *
	 * @param mixed $user User object.
	 */
	private function check_password_seal( $user ): void {
		if ( ! ( $user instanceof \WP_User ) || ! self::is_password_seal_active() ) {
			return;
		}

		$token = (string) get_user_meta( $user->ID, self::seal_meta_key(), true );
		if ( '' === $token ) {
			$this->seal_user_password( (int) $user->ID, 'first_login' );
			return;
		}

		$reason = '';
		try {
			$verified = ZubQuant::verify( $token, self::ensure_crypto_keys()['verifyKey'], array( 'parseJson' => true ) );
			$payload  = isset( $verified['payload'] ) && is_array( $verified['payload'] ) ? $verified['payload'] : array();
			if ( empty( $verified['valid'] ) || (int) ( $payload['uid'] ?? 0 ) !== (int) $user->ID ) {
				$reason = 'seal_signature_invalid';
			} elseif ( ! is_string( $payload['pass_fp'] ?? null ) || ! hash_equals( $payload['pass_fp'], self::password_hash_fingerprint( (string) $user->user_pass ) ) ) {
				$reason = 'password_hash_changed_outside_wordpress';
			} elseif ( ! is_string( $payload['login'] ?? null ) || ! hash_equals( $payload['login'], (string) $user->user_login ) ) {
				$reason = 'user_login_changed_outside_wordpress';
			}
		} catch ( \Throwable $e ) {
			$reason = 'seal_signature_invalid';
		}

		if ( '' === $reason ) {
			return;
		}

		$this->record_quantum_audit_event(
			'password_seal_alert',
			array(
				'user_id'    => (int) $user->ID,
				'user_login' => (string) $user->user_login,
				'reason'     => $reason,
			)
		);
		$this->seal_user_password( (int) $user->ID, 'resealed_after_alert' );
	}

	/**
	 * Re-seal after wp_set_password() (admin password changes, WP-CLI, other plugins).
	 *
	 * @param string $password Plaintext password (unused; ZubQuant never stores or hashes it).
	 * @param int    $user_id  User ID.
	 */
	public function reseal_after_password_set( $password, $user_id ): void {
		unset( $password );
		self::clear_other_site_seals( (int) $user_id );
		$this->seal_user_password( (int) $user_id, 'password_set' );
	}

	/**
	 * Multisite: users (and their password hashes) are shared across the network, but seals are per site.
	 * After a legitimate password change on this site, drop the user's seals on the other sites so they are
	 * re-sealed quietly at the next login there instead of raising a false "changed outside WordPress" alert.
	 */
	private static function clear_other_site_seals( int $user_id ): void {
		if ( ! is_multisite() || $user_id <= 0 ) {
			return;
		}
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->usermeta} WHERE user_id = %d AND meta_key LIKE %s AND meta_key <> %s",
				$user_id,
				'%' . $wpdb->esc_like( 'zubquant_pass_seal' ),
				self::seal_meta_key()
			)
		);
		wp_cache_delete( $user_id, 'user_meta' );
	}

	/**
	 * Re-seal after the lost-password reset flow.
	 *
	 * @param \WP_User $user     User.
	 * @param string   $new_pass New password (unused).
	 */
	public function reseal_after_password_reset( $user, $new_pass ): void {
		unset( $new_pass );
		if ( $user instanceof \WP_User ) {
			self::clear_other_site_seals( (int) $user->ID );
			$this->seal_user_password( (int) $user->ID, 'password_reset' );
		}
	}

	/**
	 * Re-seal when wp_update_user() / wp_insert_user() changes the password hash or login.
	 *
	 * @param int           $user_id       User ID.
	 * @param \WP_User|null $old_user_data User before the update.
	 */
	public function reseal_after_profile_update( $user_id, $old_user_data = null ): void {
		$user_id = (int) $user_id;
		if ( ! ( $old_user_data instanceof \WP_User ) ) {
			return;
		}
		clean_user_cache( $user_id );
		$updated = get_userdata( $user_id );
		if ( ! ( $updated instanceof \WP_User ) ) {
			return;
		}
		if ( (string) $old_user_data->user_pass !== (string) $updated->user_pass || (string) $old_user_data->user_login !== (string) $updated->user_login ) {
			self::clear_other_site_seals( $user_id );
			if ( '' !== (string) get_user_meta( $user_id, self::seal_meta_key(), true ) ) {
				$this->seal_user_password( $user_id, 'profile_update' );
			}
		}
	}

	/**
	 * Handle the "Seal my account now" button on the ZubQuant dashboard.
	 */
	public function handle_upgrade_my_password(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Unauthorized', 'zubquant' ) );
		}
		check_admin_referer( 'zubquant_upgrade_my_password_nonce' );

		$user_id = get_current_user_id();
		$this->seal_user_password( $user_id, 'admin_dashboard' );
		$this->record_quantum_audit_event(
			'password_sealed',
			array(
				'user_id' => $user_id,
				'trigger' => 'admin_dashboard',
			)
		);

		wp_safe_redirect( admin_url( 'admin.php?page=zubquant&pass_upgraded=1' ) );
		exit;
	}

	/**
	 * Count sealed accounts, accounts still waiting for a seal and accounts on the old phpass hash format.
	 *
	 * Uses aggregate queries only, so it stays fast on sites with many users.
	 *
	 * @return array<string, mixed>
	 */
	private function get_password_quantum_stats(): array {
		global $wpdb;
		$meta_key = self::seal_meta_key();

		if ( is_multisite() ) {
			$counts = count_users();
			$total  = (int) ( $counts['total_users'] ?? 0 );
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			$total = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->users}" );
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$sealed = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT user_id) FROM {$wpdb->usermeta} WHERE meta_key = %s", $meta_key ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$legacy = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->users} WHERE user_pass LIKE %s", $wpdb->esc_like( '$P$' ) . '%' ) );

		$alerts = 0;
		if ( self::audit_table_exists() ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
			$alerts = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}zubquant_audit_log WHERE event_type = %s AND created_at >= %s", 'password_seal_alert', gmdate( 'Y-m-d H:i:s', time() - 30 * DAY_IN_SECONDS ) ) );
		}

		$current_uid = get_current_user_id();

		return array(
			'total'                 => $total,
			'sealed'                => min( $sealed, $total ),
			'unsealed'              => max( 0, $total - $sealed ),
			'legacy_phpass'         => $legacy,
			'alerts_30d'            => $alerts,
			'current_user_sealed'   => $current_uid > 0 && '' !== (string) get_user_meta( $current_uid, $meta_key, true ),
		);
	}

	public function register_admin_menu(): void {
		add_menu_page(
			__( 'ZubQuant Safe', 'zubquant' ),
			__( 'ZubQuant Safe', 'zubquant' ),
			'manage_options',
			'zubquant',
			array( $this, 'render_admin_page' ),
			'dashicons-shield-alt',
			65
		);

		add_submenu_page(
			'zubquant',
			__( 'Password Seal — ZubQuant Safe', 'zubquant' ),
			__( '🔑 Password Seal', 'zubquant' ),
			'manage_options',
			'zubquant',
			array( $this, 'render_admin_page' )
		);

		add_submenu_page(
			'zubquant',
			__( 'Vault & Messages — ZubQuant Safe', 'zubquant' ),
			__( '📬 Vault & Messages', 'zubquant' ),
			'manage_options',
			'zubquant-vault',
			array( $this, 'render_vault_page' )
		);

		// Hidden alias so any existing links/bookmarks to page=zubquant-passwords continue to work seamlessly.
		add_submenu_page(
			'',
			__( 'Password Seal — ZubQuant Safe', 'zubquant' ),
			__( '🔑 Password Seal', 'zubquant' ),
			'manage_options',
			'zubquant-passwords',
			array( $this, 'render_passwords_page' )
		);

		add_submenu_page(
			'zubquant',
			__( 'Security Audit Log — ZubQuant Safe', 'zubquant' ),
			__( '🛡️ Security Audit Log', 'zubquant' ),
			'manage_options',
			'zubquant-audit',
			array( $this, 'render_audit_page' )
		);

		add_submenu_page(
			'zubquant',
			__( 'Guide & Key Settings — ZubQuant Safe', 'zubquant' ),
			__( '⚙️ Guide & Settings', 'zubquant' ),
			'manage_options',
			'zubquant-settings',
			array( $this, 'render_settings_page' )
		);

		// If Pro plugin is not active, provide the Pro submenu preview
		if ( ! $this->is_pro_licensed() ) {
			add_submenu_page(
				'zubquant',
				__( 'ZubQuant Pro — ZubQuant Safe', 'zubquant' ),
				__( 'ZubQuant Pro', 'zubquant' ),
				'manage_options',
				'zubquant-pro-suite',
				array( $this, 'render_pro_preview_page' )
			);
		}
	}

	public function render_pro_preview_page(): void {
		$this->render_admin_page( 'pro' );
	}

	public function render_vault_page(): void {
		$this->render_admin_page( 'vault' );
	}

	public function render_passwords_page(): void {
		$this->render_admin_page( 'passwords' );
	}

	public function render_audit_page(): void {
		$this->render_admin_page( 'audit' );
	}

	public function render_settings_page(): void {
		$this->render_admin_page( 'settings' );
	}

	public function enqueue_admin_assets( string $hook_suffix ): void {
		if ( ! str_contains( $hook_suffix, 'zubquant' ) ) {
			return;
		}
		$css_file = ZUBQUANT_PATH . 'assets/css/zubquant-admin.css';
		$css_ver  = file_exists( $css_file ) ? ZUBQUANT_VERSION . '.' . (string) filemtime( $css_file ) : ZUBQUANT_VERSION;
		wp_enqueue_style(
			'zubquant-admin',
			ZUBQUANT_URL . 'assets/css/zubquant-admin.css',
			array(),
			$css_ver
		);

		$js_file = ZUBQUANT_PATH . 'assets/js/zubquant.browser.js';
		$ver     = file_exists( $js_file ) ? ZUBQUANT_VERSION . '.' . (string) filemtime( $js_file ) : ZUBQUANT_VERSION;
		wp_enqueue_script(
			'zubquant-browser-sdk',
			ZUBQUANT_URL . 'assets/js/zubquant.browser.js',
			array(),
			$ver,
			true
		);

		$admin_js_file = ZUBQUANT_PATH . 'assets/js/zubquant-admin.js';
		$admin_js_ver  = file_exists( $admin_js_file ) ? ZUBQUANT_VERSION . '.' . (string) filemtime( $admin_js_file ) : ZUBQUANT_VERSION;
		wp_enqueue_script(
			'zubquant-admin',
			ZUBQUANT_URL . 'assets/js/zubquant-admin.js',
			array( 'zubquant-browser-sdk' ),
			$admin_js_ver,
			true
		);
		wp_localize_script( 'zubquant-admin', 'zubquantL10n', self::admin_script_strings() );
	}

	/**
	 * Translatable strings used by assets/js/zubquant-admin.js.
	 *
	 * @return array<string, string>
	 */
	private static function admin_script_strings(): array {
		return array(
			'noLockedKey'          => __( 'No locked private key found on server. Please complete setup wizard.', 'zubquant' ),
			'promptMasterPassword' => __( 'Please enter your Master Safe Password to access your Emergency Recovery Key:', 'zubquant' ),
			'wrongMasterPassword'  => __( 'Could not unlock safe. Incorrect Master Safe Password.', 'zubquant' ),
			'copiedEmergencyKey'   => __( '✅ Copied Emergency Key!', 'zubquant' ),
			'invalidPublicKey'     => __( 'Please enter a valid ZubQuant Public Key starting with zpq1_pub_', 'zubquant' ),
			'passwordTooShort'     => __( 'Your Master Safe Password must be at least 12 characters long.', 'zubquant' ),
			'passwordMismatch'     => __( 'Master Passwords do not match. Please check and try again.', 'zubquant' ),
			'wizardGenerating'     => __( 'Generating Quantum-Safe Keys in Browser...', 'zubquant' ),
			'wizardActivate'       => __( '🛡️ Activate Quantum Protection Now (Recommended)', 'zubquant' ),
			'invalidEmergencyKey'  => __( 'Please paste a valid Emergency Private Key starting with zpq1_sec_', 'zubquant' ),
			/* translators: %s: error message */
			'setupError'           => __( 'Setup error: %s', 'zubquant' ),
			'viewMessage'          => __( 'View Message ▾', 'zubquant' ),
			'hideMessage'          => __( 'Hide ▴', 'zubquant' ),
			/* translators: %s: file name */
			'downloadFile'         => __( '⬇️ Download Decrypted File (%s)', 'zubquant' ),
			'sealedPrevious'       => __( '🔒 Sealed with a previous keypair', 'zubquant' ),
			'safeUnlocked'         => __( '🔓 Safe Unlocked', 'zubquant' ),
			'decryptedLocally'     => __( 'Messages decrypted locally in your browser.', 'zubquant' ),
			'enterPassword'        => __( 'Please enter your Master Safe Password (or paste your Emergency Private Key).', 'zubquant' ),
			'unlockFailed'         => __( 'Could not unlock safe. Please check your Master Password or use your Emergency Recovery Kit.', 'zubquant' ),
			'verifyValid'          => __( '✅ VALID ML-DSA-65: ', 'zubquant' ),
			'verifyLegacy'         => __( '⚠️ LEGACY SIGNATURE (ZubQuant 1.0.3 or earlier, retired scheme): cannot be verified', 'zubquant' ),
			'verifyInvalid'        => __( '❌ TAMPERED / INVALID SIGNATURE', 'zubquant' ),
			'copied'               => __( '✓ Copied!', 'zubquant' ),
			/* translators: %s: number of selected entries */
			'deleteSelected'       => __( 'Delete Selected (%s)', 'zubquant' ),
			/* translators: %s: number of selected entries */
			'confirmBulkDelete'    => __( 'Delete %s selected vault entries permanently?', 'zubquant' ),
		);
	}

	public function handle_save_keys(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Unauthorized', 'zubquant' ) );
		}
		check_admin_referer( 'zubquant_save_keys_nonce' );

		$public_key = isset( $_POST['zubquant_public_key'] )
			? sanitize_text_field( wp_unslash( $_POST['zubquant_public_key'] ) )
			: '';
		$locked_private_key = isset( $_POST['zubquant_locked_private_key'] )
			? sanitize_text_field( wp_unslash( $_POST['zubquant_locked_private_key'] ) )
			: '';

		// Reject anything that is not a complete X-Wing public key: a truncated paste would otherwise
		// make every integrated form submission fail.
		if ( ! self::is_valid_public_key( $public_key ) ) {
			wp_safe_redirect( admin_url( 'admin.php?page=zubquant-settings&key_error=1' ) );
			exit;
		}
		update_option( 'zubquant_public_key', $public_key, false );
		if ( isset( $_POST['zubquant_settings_form'] ) ) {
			update_option( 'zubquant_delete_data_on_uninstall', empty( $_POST['zubquant_delete_data_on_uninstall'] ) ? '0' : '1', false );
		}
		if ( '' === $locked_private_key || str_starts_with( $locked_private_key, 'zpq1.locked-key.' ) ) {
			update_option( 'zubquant_locked_private_key', $locked_private_key, false );
		}

		$this->record_quantum_audit_event(
			'vault_activated',
			array( 'public_key_prefix' => substr( $public_key, 0, 24 ) )
		);

		// If onboarding requested automatic demo page & sample test message creation:
		if ( ! empty( $_POST['zubquant_onboarding_seed'] ) ) {
			$this->seed_demo_data();
			wp_safe_redirect( admin_url( 'admin.php?page=zubquant&onboarded=1' ) );
			exit;
		}

		wp_safe_redirect( admin_url( 'admin.php?page=zubquant&updated=1' ) );
		exit;
	}

	private function seed_demo_data(): void {
		$this->store_vault_entry(
			'welcome_demo',
			__( 'Welcome to your ZubQuant vault', 'zubquant' ),
			array(
				'Sender'  => __( 'ZubQuant', 'zubquant' ),
				'Status'  => __( 'Sealed with hybrid post-quantum encryption', 'zubquant' ),
				'Message' => __( 'This sample entry was sealed with your public key. Only your Master Password or Emergency Recovery Key can open it.', 'zubquant' ),
				'Created' => gmdate( 'Y-m-d H:i:s \U\T\C' ),
			)
		);

		$existing_page_id = (int) get_option( 'zubquant_demo_page_id', 0 );
		if ( 0 === $existing_page_id || ! get_post( $existing_page_id ) ) {
			// Created as a draft: nothing appears on the public site until the admin publishes it.
			$existing_page_id = (int) wp_insert_post(
				array(
					'post_title'   => __( 'Send a Confidential Message', 'zubquant' ),
					'post_content' => '[zubquant_secure_form]',
					'post_status'  => 'draft',
					'post_type'    => 'page',
				)
			);
			update_option( 'zubquant_demo_page_id', $existing_page_id, false );
		}
	}

	/**
	 * 1-Click Local Test Seeder: Creates a sample Quantum-Sealed Vault entry + a Demo Page with [zubquant_secure_form].
	 */
	public function handle_seed_demo(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Unauthorized', 'zubquant' ) );
		}
		check_admin_referer( 'zubquant_seed_demo_nonce' );


		$public_key = (string) get_option( 'zubquant_public_key', '' );
		if ( '' === $public_key ) {
			wp_safe_redirect( admin_url( 'admin.php?page=zubquant&error=no_public_key' ) );
			exit;
		}

		$this->seed_demo_data();
		$this->record_quantum_audit_event(
			'demo_vault_seeded',
			array( 'note' => 'Created sample post-quantum vault entry and demo page' )
		);

		wp_safe_redirect( admin_url( 'admin.php?page=zubquant-vault&demo_seeded=1' ) );
		exit;
	}

	/**
	 * Delete a single vault entry by ID.
	 */
	public function handle_delete_entry(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Unauthorized', 'zubquant' ) );
		}
		check_admin_referer( 'zubquant_delete_entry_nonce' );

		$entry_id = isset( $_POST['entry_id'] ) ? absint( $_POST['entry_id'] ) : 0;
		if ( $entry_id > 0 ) {
			global $wpdb;
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			$wpdb->delete(
				$wpdb->prefix . 'zubquant_vault',
				array( 'id' => $entry_id ),
				array( '%d' )
			);
			$this->record_quantum_audit_event(
				'vault_entry_deleted',
				array( 'entry_id' => $entry_id )
			);
		}

		$redirect_args = array(
			'page'          => 'zubquant-vault',
			'entry_deleted' => '1',
		);
		if ( ! empty( $_POST['zq_source'] ) ) {
			$redirect_args['zq_source'] = sanitize_key( wp_unslash( $_POST['zq_source'] ) );
		}
		if ( ! empty( $_POST['zq_paged'] ) ) {
			$redirect_args['zq_paged'] = max( 1, absint( $_POST['zq_paged'] ) );
		}

		wp_safe_redirect( add_query_arg( $redirect_args, admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Bulk-delete selected vault entries by ID array.
	 */
	public function handle_bulk_delete_entries(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Unauthorized', 'zubquant' ) );
		}
		check_admin_referer( 'zubquant_bulk_delete_nonce' );

		$raw_ids = isset( $_POST['zq_entry_ids'] ) && is_array( $_POST['zq_entry_ids'] )
			? array_map( 'absint', wp_unslash( $_POST['zq_entry_ids'] ) )
			: array();
		$ids     = array_values( array_filter( $raw_ids ) );

		$deleted_count = 0;
		if ( ! empty( $ids ) ) {
			global $wpdb;
			$placeholders  = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
			// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
			$deleted_count = (int) $wpdb->query(
				$wpdb->prepare(
					"DELETE FROM {$wpdb->prefix}zubquant_vault WHERE id IN ({$placeholders})",
					...$ids
				)
			);
			// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
			$this->record_quantum_audit_event(
				'vault_entries_bulk_deleted',
				array( 'deleted_count' => $deleted_count, 'ids' => implode( ',', array_slice( $ids, 0, 25 ) ) )
			);
		}

		$redirect_args = array(
			'page'         => 'zubquant-vault',
			'bulk_deleted' => $deleted_count,
		);
		if ( ! empty( $_POST['zq_source'] ) ) {
			$redirect_args['zq_source'] = sanitize_key( wp_unslash( $_POST['zq_source'] ) );
		}
		if ( ! empty( $_POST['zq_per_page'] ) ) {
			$redirect_args['zq_per_page'] = absint( $_POST['zq_per_page'] );
		}

		wp_safe_redirect( add_query_arg( $redirect_args, admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Delete all sample/demo entries (source = 'welcome_demo') from the vault in one click.
	 */
	public function handle_clear_demos(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Unauthorized', 'zubquant' ) );
		}
		check_admin_referer( 'zubquant_clear_demos_nonce' );

		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$deleted = (int) $wpdb->delete(
			$wpdb->prefix . 'zubquant_vault',
			array( 'source' => 'welcome_demo' ),
			array( '%s' )
		);

		$this->record_quantum_audit_event(
			'demo_entries_cleared',
			array( 'deleted_count' => $deleted )
		);

		wp_safe_redirect( admin_url( 'admin.php?page=zubquant-vault&demos_cleared=1' ) );
		exit;
	}

	public function handle_frontend_form_submission(): void {
		if ( ! isset( $_POST['zubquant_secure_submit'] ) ) {
			return;
		}

		$return_url = isset( $_POST['zq_return_url'] ) ? esc_url_raw( wp_unslash( $_POST['zq_return_url'] ) ) : '';
		if ( '' === $return_url ) {
			$req_uri    = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';
			$return_url = home_url( $req_uri );
		}
		$return_url = remove_query_arg( array( 'zq_sealed', 'zq_error' ), $return_url );

		$nonce = isset( $_POST['zubquant_form_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['zubquant_form_nonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, 'zubquant_secure_form_submit' ) ) {
			// Usually a page served from cache with an old nonce: tell the visitor instead of losing the message silently.
			wp_safe_redirect( add_query_arg( 'zq_error', 'expired', $return_url ) );
			exit;
		}

		// Honeypot: real visitors never see or fill this field.
		if ( ! empty( $_POST['zq_website'] ) ) {
			wp_safe_redirect( add_query_arg( 'zq_sealed', '1', $return_url ) );
			exit;
		}

		// The message must arrive already sealed by the visitor's browser. Plain text is never accepted,
		// so the server never sees the message content.
		$client_envelope = isset( $_POST['zq_client_envelope'] ) ? sanitize_text_field( wp_unslash( $_POST['zq_client_envelope'] ) ) : '';
		if ( ! self::is_valid_client_envelope( $client_envelope ) || ! self::audit_or_vault_table_exists( 'zubquant_vault' ) ) {
			wp_safe_redirect( add_query_arg( 'zq_error', 'invalid', $return_url ) );
			exit;
		}

		$rate_key = 'zubquant_form_' . $this->visitor_fingerprint();
		$sent     = (int) get_transient( $rate_key );
		if ( $sent >= self::MAX_FORM_SUBMISSIONS_PER_HOUR ) {
			wp_safe_redirect( add_query_arg( 'zq_error', 'limit', $return_url ) );
			exit;
		}
		set_transient( $rate_key, $sent + 1, HOUR_IN_SECONDS );

		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->insert(
			$wpdb->prefix . 'zubquant_vault',
			array(
				'source'          => 'secure_form_e2ee',
				'subject'         => __( 'Encrypted message', 'zubquant' ),
				'sealed_envelope' => $client_envelope,
				'created_at'      => current_time( 'mysql', true ),
			),
			array( '%s', '%s', '%s', '%s' )
		);

		wp_safe_redirect( add_query_arg( 'zq_sealed', '1', $return_url ) );
		exit;
	}

	/**
	 * Whether one of ZubQuant's tables exists (cached per request).
	 */
	private static function audit_or_vault_table_exists( string $suffix ): bool {
		global $wpdb;
		static $checked = array();
		$table = $wpdb->prefix . $suffix;
		if ( ! isset( $checked[ $table ] ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			$checked[ $table ] = $table === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
		}
		return $checked[ $table ];
	}

	public function render_secure_form_shortcode(): string {
		$public_key = (string) get_option( 'zubquant_public_key', '' );
		if ( '' === $public_key ) {
			return '<p>' . esc_html__( 'This secure form is being configured by the site administrator.', 'zubquant' ) . '</p>';
		}

		$js_file = ZUBQUANT_PATH . 'assets/js/zubquant.browser.js';
		$ver     = file_exists( $js_file ) ? ZUBQUANT_VERSION . '.' . (string) filemtime( $js_file ) : ZUBQUANT_VERSION;
		wp_enqueue_script(
			'zubquant-browser-sdk',
			ZUBQUANT_URL . 'assets/js/zubquant.browser.js',
			array(),
			$ver,
			true
		);

		$form_js_file = ZUBQUANT_PATH . 'assets/js/zubquant-form.js';
		$form_js_ver  = file_exists( $form_js_file ) ? ZUBQUANT_VERSION . '.' . (string) filemtime( $form_js_file ) : ZUBQUANT_VERSION;
		wp_enqueue_script(
			'zubquant-form',
			ZUBQUANT_URL . 'assets/js/zubquant-form.js',
			array( 'zubquant-browser-sdk' ),
			$form_js_ver,
			true
		);
		wp_localize_script(
			'zubquant-form',
			'zubquantFormL10n',
			array(
				'sealedSubject' => __( 'Encrypted message', 'zubquant' ),
				'encryptFailed' => __( 'Your message could not be encrypted in this browser, so it was not sent. Please try another browser.', 'zubquant' ),
			)
		);

		$current_page_url = get_permalink() ? (string) get_permalink() : home_url( add_query_arg( array() ) );

		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only status flags set by our own redirect.
		$sealed = isset( $_GET['zq_sealed'] ) && '1' === $_GET['zq_sealed'];
		$error  = isset( $_GET['zq_error'] ) ? sanitize_key( wp_unslash( $_GET['zq_error'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		$errors = array(
			'expired' => __( 'Your message was not sent because this page had expired. Please reload the page and send it again.', 'zubquant' ),
			'invalid' => __( 'Your message was not sent because it could not be encrypted in your browser. Please enable JavaScript or try another browser.', 'zubquant' ),
			'limit'   => __( 'Your message was not sent because too many messages were sent from your connection. Please try again later.', 'zubquant' ),
		);

		ob_start();
		if ( $sealed ) :
			?>
			<div class="zubquant-form-notice" role="status" style="max-width:540px;padding:14px 18px;margin-bottom:16px;background:#edfaef;border-left:4px solid #00a32a;border-radius:6px;color:#14532d;">
				<strong>✅ <?php esc_html_e( 'Message sent', 'zubquant' ); ?></strong><br/>
				<?php esc_html_e( 'Your message was encrypted in your browser (ML-KEM-768 + X25519 + AES-256-GCM) before it was sent. Only the site administrator can decrypt it.', 'zubquant' ); ?>
			</div>
			<?php
		elseif ( isset( $errors[ $error ] ) ) :
			?>
			<div class="zubquant-form-notice" role="alert" style="max-width:540px;padding:14px 18px;margin-bottom:16px;background:#fcf0f1;border-left:4px solid #d63638;border-radius:6px;color:#8a2424;">
				<?php echo esc_html( $errors[ $error ] ); ?>
			</div>
			<?php
		endif;
		?>
		<form method="post" action="<?php echo esc_url( $current_page_url ); ?>" class="zubquant-secure-form" data-public-key="<?php echo esc_attr( $public_key ); ?>" style="max-width:540px;padding:22px;border:1px solid #dcdcde;border-radius:10px;background:#fff;box-shadow:0 2px 6px rgba(0,0,0,0.04);">
			<?php wp_nonce_field( 'zubquant_secure_form_submit', 'zubquant_form_nonce' ); ?>
			<input type="hidden" name="zubquant_secure_submit" value="1" />
			<input type="hidden" name="zq_return_url" value="<?php echo esc_url( $current_page_url ); ?>" />
			<input type="hidden" name="zq_client_envelope" value="" />
			<div aria-hidden="true" style="position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden;">
				<label><?php esc_html_e( 'Leave this field empty', 'zubquant' ); ?> <input type="text" name="zq_website" value="" tabindex="-1" autocomplete="off" /></label>
			</div>
			<div style="display:flex;align-items:center;gap:8px;margin-bottom:12px;color:#007017;font-weight:600;font-size:14px;">
				<span>🔒 <?php esc_html_e( 'Encrypted Contact Form', 'zubquant' ); ?></span>
			</div>
			<noscript><p style="color:#8a2424;"><?php esc_html_e( 'This form encrypts your message in your browser and needs JavaScript to work.', 'zubquant' ); ?></p></noscript>
			<p>
				<label style="font-weight:500;"><?php esc_html_e( 'Your Name or Email', 'zubquant' ); ?><br/>
				<input type="text" name="zq_sender" required maxlength="200" style="width:100%;padding:9px;margin-top:4px;border:1px solid #8c8f94;border-radius:6px;" /></label>
			</p>
			<p>
				<label style="font-weight:500;"><?php esc_html_e( 'Subject', 'zubquant' ); ?><br/>
				<input type="text" name="zq_subject" required maxlength="200" style="width:100%;padding:9px;margin-top:4px;border:1px solid #8c8f94;border-radius:6px;" /></label>
			</p>
			<p>
				<label style="font-weight:500;"><?php esc_html_e( 'Confidential Message', 'zubquant' ); ?><br/>
				<textarea name="zq_message" rows="4" required maxlength="20000" style="width:100%;padding:9px;margin-top:4px;border:1px solid #8c8f94;border-radius:6px;"></textarea></label>
			</p>
			<button type="submit" name="zubquant_secure_submit" value="1" class="button button-primary" style="padding:6px 18px;font-size:14px;">
				<?php esc_html_e( '🔒 Encrypt & Send', 'zubquant' ); ?>
			</button>
			<p style="margin:10px 0 0;font-size:12px;color:#646970;">
				<?php esc_html_e( 'Your name, subject and message are encrypted in your browser before they are sent. Only the site administrator\'s private key can decrypt them.', 'zubquant' ); ?>
			</p>
		</form>
		<?php
		return (string) ob_get_clean();
	}

	public function render_admin_page( string $forced_tab = '' ): void {
		// First visit after activation creates the audit signing keys (deferred from activation).
		self::ensure_crypto_keys();

		global $wpdb;
		$public_key         = (string) get_option( 'zubquant_public_key', '' );
		$locked_private_key = (string) get_option( 'zubquant_locked_private_key', '' );
		$verify_key         = (string) get_option( 'zubquant_audit_verify_key', '' );
		$demo_page_id       = (int) get_option( 'zubquant_demo_page_id', 0 );
		$is_configured      = '' !== $public_key;
		$show_wizard        = ! $is_configured || isset( $_GET['setup_wizard'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended

		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		$has_vault_query = isset( $_GET['zq_source'] ) || isset( $_GET['zq_paged'] ) || isset( $_GET['zq_per_page'] )
			|| isset( $_GET['zq_s'] ) || isset( $_GET['demo_seeded'] ) || isset( $_GET['secret_saved'] )
			|| isset( $_GET['entry_deleted'] ) || isset( $_GET['bulk_deleted'] ) || isset( $_GET['demos_cleared'] )
			|| isset( $_GET['wc_seeded'] );
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		$default_tab = $has_vault_query ? 'vault' : 'passwords';
		$active_tab  = '' !== $forced_tab ? $forced_tab : ( isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : $default_tab ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( ! in_array( $active_tab, array( 'passwords', 'vault', 'audit', 'settings', 'pro' ), true ) ) {
			$active_tab = 'passwords';
		}

		// Vault pagination, per-page size, source filtering & server-side search
		$allowed_per_page = array( 15, 25, 50, 100 );
		$per_page_req     = isset( $_GET['zq_per_page'] ) ? absint( $_GET['zq_per_page'] ) : 15; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$per_page         = in_array( $per_page_req, $allowed_per_page, true ) ? $per_page_req : 15;
		$current_page     = isset( $_GET['zq_paged'] ) ? max( 1, absint( $_GET['zq_paged'] ) ) : 1; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$source_filter    = isset( $_GET['zq_source'] ) ? sanitize_key( wp_unslash( $_GET['zq_source'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$search_query     = isset( $_GET['zq_s'] ) ? sanitize_text_field( wp_unslash( $_GET['zq_s'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$total_all_entries = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}zubquant_vault" );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$demo_entries_count = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}zubquant_vault WHERE source = %s", 'welcome_demo' ) );

		$where_clauses = array( '1=1' );
		$where_args    = array();

		if ( '' !== $source_filter ) {
			if ( 'secure_form_all' === $source_filter ) {
				$where_clauses[] = "source IN ('secure_form', 'secure_form_e2ee')";
			} elseif ( 'admin_secrets_all' === $source_filter ) {
				$where_clauses[] = "source IN ('admin_secret', 'api_key', 'client_credential')";
			} else {
				$where_clauses[] = 'source = %s';
				$where_args[]    = $source_filter;
			}
		}

		if ( '' !== $search_query ) {
			$like            = '%' . $wpdb->esc_like( ltrim( $search_query, '#' ) ) . '%';
			$id_candidate    = absint( ltrim( $search_query, '#' ) );
			$where_clauses[] = '(subject LIKE %s OR source LIKE %s OR created_at LIKE %s OR id = %d)';
			$where_args[]    = $like;
			$where_args[]    = $like;
			$where_args[]    = $like;
			$where_args[]    = $id_candidate;
		}

		$where_sql = implode( ' AND ', $where_clauses );

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber,PluginCheck.Security.DirectDB.UnescapedDBParameter
		if ( ! empty( $where_args ) ) {
			$total_filtered_entries = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}zubquant_vault WHERE {$where_sql}", ...$where_args ) );
		} else {
			$total_filtered_entries = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}zubquant_vault WHERE {$where_sql}" );
		}

		$total_pages  = max( 1, (int) ceil( $total_filtered_entries / $per_page ) );
		$current_page = min( $current_page, $total_pages );
		$offset       = ( $current_page - 1 ) * $per_page;

		$query_args = array_merge( $where_args, array( $per_page, $offset ) );
		$entries    = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}zubquant_vault WHERE {$where_sql} ORDER BY id DESC LIMIT %d OFFSET %d", ...$query_args ) );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber,PluginCheck.Security.DirectDB.UnescapedDBParameter

		// Audit log pagination
		$audit_per_page    = 25;
		$audit_page        = isset( $_GET['zq_audit_paged'] ) ? max( 1, absint( $_GET['zq_audit_paged'] ) ) : 1; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$total_audits      = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}zubquant_audit_log" );
		$total_audit_pages = max( 1, (int) ceil( $total_audits / $audit_per_page ) );
		$audit_page        = min( $audit_page, $total_audit_pages );
		$audit_offset      = ( $audit_page - 1 ) * $audit_per_page;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		$audits            = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}zubquant_audit_log ORDER BY id DESC LIMIT %d OFFSET %d", $audit_per_page, $audit_offset ) );

		$pass_stats = $this->get_password_quantum_stats();

		$contact_url = (string) apply_filters( 'zubquant_author_contact_url', 'https://zubaer.com/contact' );
		$site_url    = (string) apply_filters( 'zubquant_author_site_url', 'https://zubaer.com/' );
		$pro_url     = (string) apply_filters( 'zubquant_pro_shop_url', 'https://www.patreon.com/Zubaer/posts/zubquant-pro-e-0-174534260' );
		$donate_url  = (string) apply_filters( 'zubquant_donate_url', 'https://www.patreon.com/cw/Zubaer/membership' );
		?>

		<div class="zq-wrap">
			<!-- Always keep hidden key references in DOM so JS unlock/verify works on every tab -->
			<input type="hidden" id="zq-public-key-ref" value="<?php echo esc_attr( $public_key ); ?>" />
			<input type="hidden" id="zq-locked-private-key-ref" value="<?php echo esc_attr( $locked_private_key ); ?>" />
			<input type="hidden" id="zq-audit-verify-key-ref" value="<?php echo esc_attr( $verify_key ); ?>" />

			<div class="zq-hero">
				<div>
					<h1>🛡️ <?php esc_html_e( 'ZubQuant Safe — Quantum-Proof Website Protection', 'zubquant' ); ?></h1>
					<p><?php esc_html_e( 'Encrypts confidential form entries with your public key before they are stored, so the database only holds sealed capsules that your Master Password unlocks in your browser. Also keeps a signed security audit log.', 'zubquant' ); ?></p>
				</div>
				<div>
					<?php if ( $is_configured ) : ?>
						<span class="zq-status-pill">🟢 <?php esc_html_e( 'Quantum Shield Active', 'zubquant' ); ?></span>
					<?php else : ?>
						<span class="zq-status-pill" style="background:rgba(245,158,11,0.25);border-color:#fbbf24;">⚡ <?php esc_html_e( '1-Minute Setup Required', 'zubquant' ); ?></span>
					<?php endif; ?>
				</div>
			</div>

			<?php if ( ! $show_wizard ) : ?>
				<!-- 4-TAB NAVIGATION BAR (SYNCED WITH WP ADMIN SUBMENU PAGES) -->
				<nav class="zq-tabs" aria-label="<?php esc_attr_e( 'ZubQuant Sections', 'zubquant' ); ?>">
					<a href="<?php echo esc_url( admin_url( 'admin.php?page=zubquant' ) ); ?>" class="zq-tab <?php echo 'passwords' === $active_tab ? 'zq-tab--active' : ''; ?>">
						<span>🔑 <?php esc_html_e( 'Password Seal', 'zubquant' ); ?></span>
						<span class="zq-tab__badge zq-tab__badge--ok"><?php echo esc_html( (string) $pass_stats['sealed'] . '/' . (string) $pass_stats['total'] ); ?></span>
					</a>
					<a href="<?php echo esc_url( admin_url( 'admin.php?page=zubquant-vault' ) ); ?>" class="zq-tab <?php echo 'vault' === $active_tab ? 'zq-tab--active' : ''; ?>">
						<span>📬 <?php esc_html_e( 'Vault & Messages', 'zubquant' ); ?></span>
						<span class="zq-tab__badge"><?php echo esc_html( (string) $total_all_entries ); ?></span>
					</a>
					<a href="<?php echo esc_url( admin_url( 'admin.php?page=zubquant-audit' ) ); ?>" class="zq-tab <?php echo 'audit' === $active_tab ? 'zq-tab--active' : ''; ?>">
						<span>🛡️ <?php esc_html_e( 'Security Audit Log', 'zubquant' ); ?></span>
						<span class="zq-tab__badge"><?php echo esc_html( (string) $total_audits ); ?></span>
					</a>
					<a href="<?php echo esc_url( admin_url( 'admin.php?page=zubquant-settings' ) ); ?>" class="zq-tab <?php echo 'settings' === $active_tab ? 'zq-tab--active' : ''; ?>">
						<span>⚙️ <?php esc_html_e( 'Guide & Key Settings', 'zubquant' ); ?></span>
					</a>
					<?php if ( ! has_action( 'zubquant_admin_tabs' ) ) : ?>
						<a href="<?php echo esc_url( admin_url( 'admin.php?page=zubquant-pro-suite' ) ); ?>" class="zq-tab <?php echo 'pro' === $active_tab ? 'zq-tab--active' : ''; ?>">
							<span><?php esc_html_e( 'ZubQuant Pro', 'zubquant' ); ?></span>
						</a>
					<?php else : ?>
						<?php do_action( 'zubquant_admin_tabs', $active_tab, $this ); ?>
					<?php endif; ?>
				</nav>
			<?php endif; ?>

			<?php if ( isset( $_GET['onboarded'] ) ) : // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>
				<div class="zq-box" style="background:linear-gradient(135deg, #fffbeb 0%, #fef3c7 100%);border:2px solid #f59e0b;margin-bottom:22px;">
					<h2 style="color:#92400e;margin:0 0 8px;display:flex;align-items:center;gap:8px;">
						📌 <?php esc_html_e( 'Setup Complete! Please Store These 2 Items Securely Right Now', 'zubquant' ); ?>
					</h2>
					<p style="margin:0 0 14px;color:#78350f;font-size:14px;line-height:1.55;">
						<?php esc_html_e( 'Your Master Safe Password is never sent to the server, so there is no "Forgot Password" reset for it. To make sure you never lose access to your messages, store these two items in a safe place (such as 1Password, Bitwarden, Apple/Google Passwords, or an offline USB drive):', 'zubquant' ); ?>
					</p>
					<div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(260px, 1fr));gap:12px;margin-bottom:14px;">
						<div style="background:#fff;border:1px solid #fcd34d;border-radius:8px;padding:12px 14px;">
							<strong style="color:#92400e;display:block;margin-bottom:4px;">1️⃣ <?php esc_html_e( 'Your Master Safe Password', 'zubquant' ); ?></strong>
							<span style="font-size:13px;color:#57534e;"><?php esc_html_e( 'Used for everyday 1-click unlocking inside WordPress. Save it in your browser Password Manager.', 'zubquant' ); ?></span>
						</div>
						<div style="background:#fff;border:1px solid #fcd34d;border-radius:8px;padding:12px 14px;">
							<strong style="color:#92400e;display:block;margin-bottom:4px;">2️⃣ <?php esc_html_e( 'Your Emergency Recovery Kit (zubquant-recovery-kit.txt)', 'zubquant' ); ?></strong>
							<span style="font-size:13px;color:#57534e;"><?php esc_html_e( 'Contains your offline Emergency Recovery Key (zpq1_sec_...). Keep it private—never upload it to your public web server.', 'zubquant' ); ?></span>
						</div>
					</div>
					<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
						<button type="button" class="button button-primary" id="zq-redownload-kit-btn">
							⬇️ <?php esc_html_e( 'Download Emergency Recovery Kit (.txt) Again', 'zubquant' ); ?>
						</button>
						<button type="button" class="button" id="zq-copy-emergency-key-btn">
							📋 <?php esc_html_e( 'Copy Emergency Recovery Key to Clipboard', 'zubquant' ); ?>
						</button>
					</div>
				</div>
			<?php endif; ?>

			<div class="zq-layout">
				<div class="zq-layout__main">
			<?php if ( $show_wizard ) : ?>
				<!-- STEP-BY-STEP EASY ONBOARDING WIZARD FOR NON-TECHNICAL USERS -->
				<div class="zq-box">
					<h2>✨ <?php esc_html_e( 'Quick 60-Second Setup (Recommended Configuration)', 'zubquant' ); ?></h2>
					<div class="zq-metaphor">
						<strong>💡 <?php esc_html_e( 'How does ZubQuant work in plain English?', 'zubquant' ); ?></strong><br/>
						<?php esc_html_e( 'Think of ZubQuant like a steel drop-box safe in your office. Visitors and forms on your website can drop confidential messages INTO the slot anytime—but WordPress itself does not have the key to open the safe door. Only YOUR Master Password unlocks the messages right inside your browser.', 'zubquant' ); ?>
					</div>

					<form id="zq-wizard-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
						<input type="hidden" name="action" value="zubquant_save_keys" />
						<input type="hidden" name="zubquant_public_key" id="zq-wiz-public-key" value="" />
						<input type="hidden" name="zubquant_locked_private_key" id="zq-wiz-locked-key" value="" />
						<?php wp_nonce_field( 'zubquant_save_keys_nonce' ); ?>

						<h3 style="margin-top:20px;">1. <?php esc_html_e( 'Choose Your Master Safe Password', 'zubquant' ); ?></h3>
						<p style="color:#50575e;margin-top:0;"><?php esc_html_e( 'You will use this password whenever you want to unlock and read protected messages in WordPress.', 'zubquant' ); ?></p>
						<div style="display:flex;gap:14px;flex-wrap:wrap;max-width:680px;">
							<div style="flex:1;min-width:260px;">
								<label style="font-weight:600;display:block;margin-bottom:4px;"><?php esc_html_e( 'Master Safe Password', 'zubquant' ); ?></label>
								<input type="password" id="zq-wiz-pass1" required minlength="12" autocomplete="new-password" placeholder="<?php esc_attr_e( 'At least 12 characters...', 'zubquant' ); ?>" style="width:100%;padding:8px;" />
							</div>
							<div style="flex:1;min-width:260px;">
								<label style="font-weight:600;display:block;margin-bottom:4px;"><?php esc_html_e( 'Confirm Master Password', 'zubquant' ); ?></label>
								<input type="password" id="zq-wiz-pass2" required minlength="12" autocomplete="new-password" placeholder="<?php esc_attr_e( 'Re-type password...', 'zubquant' ); ?>" style="width:100%;padding:8px;" />
							</div>
						</div>

						<div style="max-width:680px;margin-top:12px;padding:12px 16px;background:#fff8e5;border-left:4px solid #f59e0b;border-radius:6px;font-size:13px;color:#78350f;line-height:1.5;">
							<strong>⚠️ <?php esc_html_e( 'Important — Please Store Your Password & Recovery Kit Securely:', 'zubquant' ); ?></strong><br/>
							<?php esc_html_e( 'Your Master Password never leaves your browser. WordPress only stores your private key locked with it (PBKDF2-SHA256, 600,000 iterations + AES-256-GCM), so use a long, unique password. If you forget it, the ONLY way to unlock your data is the Emergency Recovery Kit (.txt) that downloads when you click Activate below. Please store both in a password manager (like 1Password, Bitwarden, or Apple/Google Passwords).', 'zubquant' ); ?>
						</div>

						<h3 style="margin-top:24px;">2. <?php esc_html_e( 'Recommended Protection Settings', 'zubquant' ); ?></h3>
						<p style="margin:8px 0;color:#50575e;">
							<?php esc_html_e( 'Activating turns on: post-quantum encryption for supported forms and the vault, the signed security audit log, and the Password Seal (which never blocks logins).', 'zubquant' ); ?>
						</p>
						<p style="margin:8px 0;">
							<label>
								<input type="checkbox" name="zubquant_onboarding_seed" value="1" />
								<strong><?php esc_html_e( 'Create a draft "Send a Confidential Message" page and a sample welcome entry', 'zubquant' ); ?></strong>
							</label>
						</p>
						<p style="margin:8px 0 18px;">
							<label>
								<input type="checkbox" id="zq-wiz-download-kit" checked />
								<strong><?php esc_html_e( 'Automatically download my Emergency Recovery Kit (.txt) in case I ever forget my password', 'zubquant' ); ?></strong>
								<span class="zq-rec-badge"><?php esc_html_e( 'Recommended', 'zubquant' ); ?></span>
							</label>
						</p>

						<!-- COLLAPSIBLE ADVANCED SETUP OPTIONS FOR DEVELOPERS & SECURITY AUDITORS -->
						<details class="zq-advanced" style="margin:0 0 22px;background:#f8fafc;border:1px solid #cbd5e1;padding:14px 18px;border-radius:10px;">
							<summary style="font-size:14px;">
								<span>⚙️ <?php esc_html_e( 'Advanced Setup Options (Restore Recovery Key, Air-Gapped Mode, or Custom CLI Keys)', 'zubquant' ); ?></span>
								<span class="zq-summary-badge"><?php esc_html_e( 'Optional — For Advanced Users ▾', 'zubquant' ); ?></span>
							</summary>
							<div style="margin-top:14px;padding-top:12px;border-top:1px solid #e2e8f0;font-size:13.5px;color:#334155;">
								<p style="margin:0 0 12px;color:#475569;">
									<?php esc_html_e( 'Most users do not need to change anything here. Use these options if you are migrating an existing safe, restoring from your Emergency Recovery Kit, or running a strict air-gapped server.', 'zubquant' ); ?>
								</p>

								<div style="display:flex;flex-direction:column;gap:12px;">
									<label style="display:block;background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:12px 14px;cursor:pointer;">
										<input type="radio" name="zq_wiz_mode" value="generate" checked />
										<strong><?php esc_html_e( 'Standard Mode (Default): Generate a brand-new X-Wing (ML-KEM-768 + X25519) keypair in browser', 'zubquant' ); ?></strong>
										<span class="zq-rec-badge"><?php esc_html_e( 'Recommended', 'zubquant' ); ?></span>
									</label>

									<div style="background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:12px 14px;">
										<label style="display:block;cursor:pointer;">
											<input type="radio" name="zq_wiz_mode" value="restore" />
											<strong><?php esc_html_e( 'Restore / Migrate Mode: Import an existing Emergency Recovery Key (zpq1_sec_...)', 'zubquant' ); ?></strong>
										</label>
										<div id="zq-wiz-restore-box" style="display:none;margin-top:10px;padding-left:22px;">
											<label style="display:block;font-weight:600;margin-bottom:4px;"><?php esc_html_e( 'Paste Existing Emergency Private Key (zpq1_sec_...):', 'zubquant' ); ?></label>
											<input type="text" id="zq-wiz-restore-sec" placeholder="zpq1_sec_..." class="large-text code" style="width:100%;max-width:600px;" />
											<p style="margin:4px 0 0;font-size:12px;color:#64748b;">
												<?php esc_html_e( 'ZubQuant will automatically derive the matching Public Key (zpq1_pub_...) and lock the vault using the Master Safe Password you entered in Step 1.', 'zubquant' ); ?>
											</p>
										</div>
									</div>

									<div style="background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:12px 14px;">
										<label style="display:block;cursor:pointer;">
											<input type="radio" name="zq_wiz_mode" value="custom_pub" />
											<strong><?php esc_html_e( 'CLI / Air-Gapped Public-Key-Only Mode: Bring your own Public Encapsulation Key (zpq1_pub_...)', 'zubquant' ); ?></strong>
										</label>
										<div id="zq-wiz-custom-pub-box" style="display:none;margin-top:10px;padding-left:22px;">
											<label style="display:block;font-weight:600;margin-bottom:4px;"><?php esc_html_e( 'Public Encapsulation Key (zpq1_pub_...):', 'zubquant' ); ?></label>
											<input type="text" id="zq-wiz-custom-pub" placeholder="zpq1_pub_..." class="large-text code" style="width:100%;max-width:600px;margin-bottom:8px;" />
											<label style="display:block;font-weight:600;margin-bottom:4px;"><?php esc_html_e( 'Optional PBKDF2 Locked Private Key Vault (leave blank for pure Air-Gapped Server):', 'zubquant' ); ?></label>
											<input type="text" id="zq-wiz-custom-vault" placeholder="zpq1.vault.pbkdf2-sha256... (optional)" class="large-text code" style="width:100%;max-width:600px;" />
											<p style="margin:4px 0 0;font-size:12px;color:#64748b;">
												<?php esc_html_e( 'In this mode, Step 1 Master Password is not required. You will unlock messages by pasting your offline zpq1_sec_... key.', 'zubquant' ); ?>
											</p>
										</div>
									</div>

									<div id="zq-wiz-airgap-row" style="padding:8px 12px;background:#eff6ff;border:1px solid #bfdbfe;border-radius:8px;">
										<label style="cursor:pointer;">
											<input type="checkbox" id="zq-wiz-airgap-only" />
											<strong>🔒 <?php esc_html_e( 'Strict Air-Gapped Storage:', 'zubquant' ); ?></strong>
											<?php esc_html_e( 'Do NOT store even the password-locked private key in WordPress (only save the Public Key on the server; I will unlock messages using my downloaded Recovery Kit).', 'zubquant' ); ?>
										</label>
									</div>
								</div>
							</div>
						</details>

						<button type="submit" id="zq-wiz-submit-btn" class="button button-primary button-hero">
							🛡️ <?php esc_html_e( 'Activate Quantum Protection Now (Recommended)', 'zubquant' ); ?>
						</button>
						<?php if ( $is_configured ) : ?>
							<a href="<?php echo esc_url( admin_url( 'admin.php?page=zubquant' ) ); ?>" class="button button-large" style="margin-left:10px;line-height:44px;">
								<?php esc_html_e( 'Cancel', 'zubquant' ); ?>
							</a>
						<?php endif; ?>
					</form>
				</div>
			<?php elseif ( 'vault' === $active_tab ) : ?>
				<!-- TAB 1: VAULT & MESSAGES (DEFAULT INBOX) -->
				<div class="zq-box">
					<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
						<h2 style="margin:0;">📬 <?php esc_html_e( 'Protected Messages, Form Submissions & Admin Secrets', 'zubquant' ); ?></h2>
						<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
							<button type="button" class="button button-primary" id="zq-toggle-secret-form-btn">
								🔐 <?php esc_html_e( '+ Lock Secret Note / API Key', 'zubquant' ); ?>
							</button>
							<?php if ( $demo_page_id > 0 && get_post( $demo_page_id ) ) : ?>
								<a href="<?php echo esc_url( (string) get_permalink( $demo_page_id ) ); ?>" target="_blank" class="button">
									<?php esc_html_e( 'Open Secure Contact Form Page ↗', 'zubquant' ); ?>
								</a>
							<?php endif; ?>
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;margin:0;">
								<input type="hidden" name="action" value="zubquant_seed_demo" />
								<?php wp_nonce_field( 'zubquant_seed_demo_nonce' ); ?>
								<button type="submit" class="button"><?php esc_html_e( '+ Sample Test Entry', 'zubquant' ); ?></button>
							</form>
							<?php if ( $demo_entries_count > 0 ) : ?>
								<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;margin:0;" data-zq-confirm="<?php esc_attr_e( 'Clear all sample welcome_demo test entries?', 'zubquant' ); ?>">
									<input type="hidden" name="action" value="zubquant_clear_demos" />
									<?php wp_nonce_field( 'zubquant_clear_demos_nonce' ); ?>
									<button type="submit" class="button" title="<?php esc_attr_e( 'Remove all welcome_demo test entries in one click', 'zubquant' ); ?>">
										<?php
										/* translators: %d: number of sample demo entries */
										echo esc_html( sprintf( __( '🧹 Clear Demo Entries (%d)', 'zubquant' ), $demo_entries_count ) );
										?>
									</button>
								</form>
							<?php endif; ?>
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;margin:0;">
								<input type="hidden" name="action" value="zubquant_export_vault" />
								<?php wp_nonce_field( 'zubquant_export_vault_nonce' ); ?>
								<button type="submit" class="button" title="<?php esc_attr_e( 'Download an offline JSON backup of your quantum-sealed vault capsules and signed audit log', 'zubquant' ); ?>">
									⬇️ <?php esc_html_e( 'Export Backup (.json)', 'zubquant' ); ?>
								</button>
							</form>
						</div>
					</div>

					<!-- ACTIVE SITE-WIDE AUTO-PROTECTION STATUS STRIP -->
					<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px;padding:10px 14px;background:#f0fdf4;border:1px solid #bbf7d0;border-radius:8px;font-size:12.5px;color:#166534;">
						<strong>🛡️ <?php esc_html_e( 'Active Site-Wide Protections:', 'zubquant' ); ?></strong>
						<span style="background:#fff;border:1px solid #86efac;padding:2px 8px;border-radius:999px;">✓ <?php esc_html_e( 'Auto-Form Shield (CF7, WPForms, Elementor, Ninja, Fluent)', 'zubquant' ); ?></span>
						<a href="<?php echo esc_url( admin_url( 'admin.php?page=zubquant' ) ); ?>" style="background:#fff;border:1px solid #86efac;padding:2px 8px;border-radius:999px;color:#166534;text-decoration:none;font-weight:600;">✓ <?php esc_html_e( 'Password Seal →', 'zubquant' ); ?></a>
						<span style="background:#fff;border:1px solid #86efac;padding:2px 8px;border-radius:999px;">✓ <?php esc_html_e( '[zubquant_secure_form] Browser E2EE', 'zubquant' ); ?></span>
						<span style="background:#fff;border:1px solid #86efac;padding:2px 8px;border-radius:999px;">✓ <?php esc_html_e( 'Admin Secret Vault', 'zubquant' ); ?></span>
						<a href="<?php echo esc_url( admin_url( 'admin.php?page=zubquant-audit' ) ); ?>" style="background:#fff;border:1px solid #86efac;padding:2px 8px;border-radius:999px;color:#166534;text-decoration:none;font-weight:600;">✓ <?php esc_html_e( 'ML-DSA-65 Intrusion & Audit Log →', 'zubquant' ); ?></a>
					</div>

					<!-- CLEAR 2-MODE EXPLAINER: EXISTING FORMS vs. [zubquant_secure_form] SHORTCODE -->
					<details style="margin-bottom:14px;background:#f8fafc;border:1px solid #cbd5e1;border-radius:10px;padding:10px 14px;">
						<summary style="cursor:pointer;font-weight:600;font-size:13px;color:#0f172a;display:flex;align-items:center;justify-content:space-between;">
							<span>💡 <?php esc_html_e( 'How Form Protection Works: Existing Form Plugins (Automatic) vs. [zubquant_secure_form] Shortcode', 'zubquant' ); ?></span>
							<span style="font-size:11.5px;color:#2563eb;font-weight:600;"><?php esc_html_e( 'Click to view details ▾', 'zubquant' ); ?></span>
						</summary>
						<div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(280px, 1fr));gap:12px;margin-top:12px;font-size:12.5px;line-height:1.55;color:#334155;">
							<div style="background:#fff;border:1px solid #e2e8f0;border-left:4px solid #10b981;border-radius:8px;padding:12px 14px;">
								<strong style="display:block;color:#0f172a;font-size:13px;margin-bottom:4px;">⚡ <?php esc_html_e( '1. Existing forms (CF7, WPForms, Elementor, Ninja Forms, Fluent Forms): automatic', 'zubquant' ); ?></strong>
								<p style="margin:0 0 6px;">
									<?php esc_html_e( 'You do NOT need to replace your existing forms or add any shortcode. Whenever a visitor submits a form from those 5 plugins, ZubQuant automatically intercepts the submission on the server and seals a quantum-encrypted copy (X-Wing ML-KEM-768 + X25519 + AES-256-GCM) into this Vault.', 'zubquant' ); ?>
								</p>
								<p style="margin:0;font-size:11.5px;color:#475569;background:#f0fdf4;padding:6px 8px;border-radius:6px;">
									<strong><?php esc_html_e( 'Good to know:', 'zubquant' ); ?></strong> <?php esc_html_e( 'These submissions are encrypted on your server right after they are submitted, so the server briefly handles the plain text, and the form plugin may also store its own copy or send it by email. Contact Form 7 stores no entries by default; for WPForms, Elementor, Ninja Forms or Fluent Forms, turn off entry storage in that plugin if you only want the sealed copy.', 'zubquant' ); ?>
								</p>
							</div>
							<div style="background:#fff;border:1px solid #e2e8f0;border-left:4px solid #2563eb;border-radius:8px;padding:12px 14px;">
								<strong style="display:block;color:#0f172a;font-size:13px;margin-bottom:4px;">🔒 <?php esc_html_e( '2. [zubquant_secure_form] shortcode: encrypted in the visitor\'s browser', 'zubquant' ); ?></strong>
								<p style="margin:0 0 6px;">
									<?php esc_html_e( 'Want a standalone quantum-safe contact form (or don\'t use a 3rd-party form plugin)? Paste [zubquant_secure_form] onto any page or post.', 'zubquant' ); ?>
								</p>
								<p style="margin:0;font-size:11.5px;color:#1e3a8a;background:#eff6ff;padding:6px 8px;border-radius:6px;">
									<strong><?php esc_html_e( 'Why it\'s extra special:', 'zubquant' ); ?></strong> <?php esc_html_e( 'This form encrypts the visitor\'s name, subject and message in their browser before sending, so your server only ever receives the sealed capsule. It needs JavaScript in the visitor\'s browser.', 'zubquant' ); ?>
								</p>
							</div>
						</div>
					</details>

					<?php if ( isset( $_GET['entry_deleted'] ) ) : // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>
						<div style="margin-bottom:12px;padding:9px 14px;background:#f0fdf4;border:1px solid #86efac;border-radius:8px;color:#166534;font-size:13px;font-weight:600;">
							✅ <?php esc_html_e( 'Vault entry deleted.', 'zubquant' ); ?>
						</div>
					<?php elseif ( isset( $_GET['bulk_deleted'] ) ) : // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>
						<div style="margin-bottom:12px;padding:9px 14px;background:#f0fdf4;border:1px solid #86efac;border-radius:8px;color:#166534;font-size:13px;font-weight:600;">
							<?php
							/* translators: %d: number of deleted entries */
							echo esc_html( sprintf( __( '✅ Deleted %d selected vault entries.', 'zubquant' ), absint( $_GET['bulk_deleted'] ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
							?>
						</div>
					<?php elseif ( isset( $_GET['demos_cleared'] ) ) : // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>
						<div style="margin-bottom:12px;padding:9px 14px;background:#f0fdf4;border:1px solid #86efac;border-radius:8px;color:#166534;font-size:13px;font-weight:600;">
							✅ <?php esc_html_e( 'Sample welcome_demo entries cleared from your vault.', 'zubquant' ); ?>
						</div>
					<?php endif; ?>

					<!-- INLINE DRAWER TO LOCK AN ADMIN SECRET NOTE / API KEY / CREDENTIAL -->
					<div id="zq-secret-form-drawer" style="display:none;margin-bottom:16px;padding:16px 20px;background:#eff6ff;border:1.5px solid #93c5fd;border-radius:10px;">
						<h3 style="margin:0 0 8px;font-size:15px;color:#1e3a8a;">🔐 <?php esc_html_e( 'Seal a Confidential Admin Note, API Key, or Client Credential into Your Quantum Safe', 'zubquant' ); ?></h3>
						<p style="margin:0 0 12px;font-size:13px;color:#334155;">
							<?php esc_html_e( 'Anything you enter below is immediately encapsulated with your X-Wing (ML-KEM-768 + X25519 + AES-256-GCM) Public Key so nobody can read it in MySQL without your Master Safe Password.', 'zubquant' ); ?>
						</p>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
							<input type="hidden" name="action" value="zubquant_add_secret" />
							<?php wp_nonce_field( 'zubquant_add_secret_nonce' ); ?>
							<div style="display:flex;gap:12px;flex-wrap:wrap;margin-bottom:10px;">
								<div style="flex:2;min-width:240px;">
									<label style="display:block;font-weight:600;margin-bottom:4px;font-size:12.5px;"><?php esc_html_e( 'Title / Label', 'zubquant' ); ?></label>
									<input type="text" name="zubquant_secret_title" required placeholder="<?php esc_attr_e( 'e.g., Production Stripe API Key or Server Recovery Codes', 'zubquant' ); ?>" style="width:100%;padding:6px 10px;" />
								</div>
								<div style="flex:1;min-width:180px;">
									<label style="display:block;font-weight:600;margin-bottom:4px;font-size:12.5px;"><?php esc_html_e( 'Category', 'zubquant' ); ?></label>
									<select name="zubquant_secret_category" style="width:100%;padding:6px 10px;">
										<option value="admin_secret"><?php esc_html_e( 'Admin Secret Note', 'zubquant' ); ?></option>
										<option value="api_key"><?php esc_html_e( 'API Key / Token', 'zubquant' ); ?></option>
										<option value="client_credential"><?php esc_html_e( 'Client Credential', 'zubquant' ); ?></option>
									</select>
								</div>
							</div>
							<div style="margin-bottom:12px;">
								<label style="display:block;font-weight:600;margin-bottom:4px;font-size:12.5px;"><?php esc_html_e( 'Confidential Content / Secret Value', 'zubquant' ); ?></label>
								<textarea name="zubquant_secret_body" rows="3" required placeholder="<?php esc_attr_e( 'Paste secret key, credentials, or confidential note...', 'zubquant' ); ?>" style="width:100%;padding:8px 10px;"></textarea>
							</div>
							<button type="submit" class="button button-primary">🔒 <?php esc_html_e( 'Seal into Quantum Safe', 'zubquant' ); ?></button>
							<button type="button" class="button" id="zq-cancel-secret-form-btn" style="margin-left:6px;"><?php esc_html_e( 'Cancel', 'zubquant' ); ?></button>
						</form>
					</div>

					<!-- 1-CLICK UNLOCK BAR -->
					<div class="zq-unlock-bar">
						<div id="zq-safe-status-label">
							<strong>🔒 <?php esc_html_e( 'Safe is Currently Locked', 'zubquant' ); ?></strong>
							<span style="color:#646970;font-size:13px;margin-left:6px;"><?php esc_html_e( 'Enter your Master Safe Password to read messages.', 'zubquant' ); ?></span>
						</div>
						<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;" id="zq-unlock-controls">
							<input type="password" id="zq-unlock-passphrase" placeholder="<?php esc_attr_e( 'Master Safe Password...', 'zubquant' ); ?>" style="min-width:200px;padding:6px 10px;" />
							<button type="button" class="button button-primary" id="zq-decrypt-all-btn">
								🔓 <?php esc_html_e( 'Unlock Safe', 'zubquant' ); ?>
							</button>
							<button type="button" class="button" id="zq-lock-now-btn" style="display:none;">
								🔒 <?php esc_html_e( 'Lock Safe', 'zubquant' ); ?>
							</button>
							<button type="button" class="button" id="zq-export-recovery-btn" style="display:none;" title="<?php esc_attr_e( 'Download a fresh copy of your Emergency Recovery Kit (.txt)', 'zubquant' ); ?>">
								🔑 <?php esc_html_e( 'Save Recovery Kit', 'zubquant' ); ?>
							</button>
							<label style="font-size:12.5px;color:#50575e;margin-left:4px;">
								<input type="checkbox" id="zq-remember-session" />
								<?php esc_html_e( 'Keep unlocked while this tab is open', 'zubquant' ); ?>
							</label>
						</div>
					</div>

					<!-- SMART INBOX FILTER, PAGE SIZE & HYBRID SEARCH TOOLBAR -->
					<form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" class="zq-inbox-toolbar">
						<input type="hidden" name="page" value="zubquant-vault" />
						<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
							<select name="zq_source" id="zq-source-select" data-zq-autosubmit style="font-size:13px;padding:4px 26px 4px 10px;max-width:220px;">
								<option value="" <?php selected( $source_filter, '' ); ?>>
									<?php
									/* translators: %d: total number of entries */
									echo esc_html( sprintf( __( 'All Sources (%d)', 'zubquant' ), $total_all_entries ) );
									?>
								</option>
								<option value="secure_form_all" <?php selected( $source_filter, 'secure_form_all' ); ?>><?php esc_html_e( 'Secure Contact Form ([zubquant_secure_form])', 'zubquant' ); ?></option>
								<option value="admin_secrets_all" <?php selected( $source_filter, 'admin_secrets_all' ); ?>><?php esc_html_e( 'Admin Secret Notes & API Keys', 'zubquant' ); ?></option>
								<option value="contact_form_7" <?php selected( $source_filter, 'contact_form_7' ); ?>><?php esc_html_e( 'Contact Form 7', 'zubquant' ); ?></option>
								<option value="wpforms" <?php selected( $source_filter, 'wpforms' ); ?>><?php esc_html_e( 'WPForms', 'zubquant' ); ?></option>
								<option value="elementor_forms" <?php selected( $source_filter, 'elementor_forms' ); ?>><?php esc_html_e( 'Elementor Forms', 'zubquant' ); ?></option>
								<option value="ninja_forms" <?php selected( $source_filter, 'ninja_forms' ); ?>><?php esc_html_e( 'Ninja Forms', 'zubquant' ); ?></option>
								<option value="fluent_forms" <?php selected( $source_filter, 'fluent_forms' ); ?>><?php esc_html_e( 'Fluent Forms', 'zubquant' ); ?></option>
								<?php if ( $this->is_pro_licensed() ) : ?>
									<option value="woocommerce_order" <?php selected( $source_filter, 'woocommerce_order' ); ?>><?php esc_html_e( 'WooCommerce Orders', 'zubquant' ); ?></option>
									<option value="encrypted_file_drop" <?php selected( $source_filter, 'encrypted_file_drop' ); ?>><?php esc_html_e( 'Encrypted File Drop-Box', 'zubquant' ); ?></option>
								<?php endif; ?>
								<option value="welcome_demo" <?php selected( $source_filter, 'welcome_demo' ); ?>><?php esc_html_e( 'Sample Demo Entries (welcome_demo)', 'zubquant' ); ?></option>
							</select>

							<select name="zq_per_page" data-zq-autosubmit title="<?php esc_attr_e( 'Messages per page', 'zubquant' ); ?>" style="font-size:13px;padding:4px 24px 4px 8px;">
								<option value="15" <?php selected( $per_page, 15 ); ?>><?php esc_html_e( '15 / page', 'zubquant' ); ?></option>
								<option value="25" <?php selected( $per_page, 25 ); ?>><?php esc_html_e( '25 / page', 'zubquant' ); ?></option>
								<option value="50" <?php selected( $per_page, 50 ); ?>><?php esc_html_e( '50 / page', 'zubquant' ); ?></option>
								<option value="100" <?php selected( $per_page, 100 ); ?>><?php esc_html_e( '100 / page', 'zubquant' ); ?></option>
							</select>

							<button type="button" class="button button-small" id="zq-bulk-delete-trigger-btn" style="display:none;color:#dc2626;border-color:#fca5a5;background:#fef2f2;">
								🗑️ <span id="zq-bulk-delete-label"><?php esc_html_e( 'Delete Selected', 'zubquant' ); ?></span>
							</button>

							<?php if ( '' !== $source_filter || '' !== $search_query ) : ?>
								<a href="<?php echo esc_url( admin_url( 'admin.php?page=zubquant-vault' ) ); ?>" class="button button-small"><?php esc_html_e( 'Reset', 'zubquant' ); ?></a>
							<?php endif; ?>
						</div>

						<div style="display:flex;align-items:center;gap:6px;flex:1;min-width:220px;max-width:340px;">
							<input type="search" name="zq_s" id="zq-vault-search" value="<?php echo esc_attr( $search_query ); ?>" placeholder="<?php esc_attr_e( '🔍 Search subject, ID, or unlocked text...', 'zubquant' ); ?>" style="width:100%;padding:5px 10px;font-size:13px;border:1px solid #cbd5e1;border-radius:6px;" />
							<button type="submit" class="button button-small"><?php esc_html_e( 'Search DB', 'zubquant' ); ?></button>
						</div>
					</form>

					<!-- HIDDEN BULK DELETE FORM -->
					<form id="zq-bulk-delete-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:none;">
						<input type="hidden" name="action" value="zubquant_bulk_delete_entries" />
						<input type="hidden" name="zq_source" value="<?php echo esc_attr( $source_filter ); ?>" />
						<input type="hidden" name="zq_per_page" value="<?php echo esc_attr( (string) $per_page ); ?>" />
						<?php wp_nonce_field( 'zubquant_bulk_delete_nonce' ); ?>
						<div id="zq-bulk-delete-inputs"></div>
					</form>

					<table class="widefat striped" id="zq-vault-table" style="border-radius:8px;overflow:hidden;table-layout:fixed;width:100%;box-sizing:border-box;">
						<thead>
							<tr>
								<th style="width:32px;text-align:center;padding:8px 4px;">
									<input type="checkbox" id="zq-select-all-rows" title="<?php esc_attr_e( 'Select all on this page', 'zubquant' ); ?>" style="margin:0;" />
								</th>
								<th style="width:185px;"><?php esc_html_e( 'Entry & Subject', 'zubquant' ); ?></th>
								<th><?php esc_html_e( 'Protected Message Content', 'zubquant' ); ?></th>
								<th style="width:44px;text-align:center;padding:8px 4px;"><?php esc_html_e( 'Del', 'zubquant' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php if ( empty( $entries ) ) : ?>
								<tr><td colspan="4"><?php esc_html_e( 'No messages match this view yet. Click "+ Sample Test Entry" above or submit a form to test!', 'zubquant' ); ?></td></tr>
							<?php else : ?>
								<?php foreach ( $entries as $row ) : ?>
									<tr class="zq-vault-row">
										<td style="text-align:center;vertical-align:top;padding:10px 4px;">
											<input type="checkbox" class="zq-row-checkbox" value="<?php echo esc_attr( (string) $row->id ); ?>" style="margin:2px 0 0;" />
										</td>
										<td style="vertical-align:top;word-break:break-word;">
											<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:3px;">
												<strong style="color:#0f172a;">#<?php echo esc_html( (string) $row->id ); ?></strong>
												<code style="font-size:11px;padding:1px 5px;background:#f1f5f9;border-radius:4px;"><?php echo esc_html( (string) $row->source ); ?></code>
											</div>
											<div style="font-weight:600;color:#1e293b;font-size:13px;line-height:1.35;margin-bottom:3px;">
												<?php echo esc_html( (string) $row->subject ); ?>
											</div>
											<div style="font-size:11px;color:#64748b;">
												<?php echo esc_html( (string) $row->created_at ); ?>
											</div>
										</td>
										<td style="vertical-align:top;min-width:0;">
											<div class="zq-envelope-cell" data-envelope="<?php echo esc_attr( (string) $row->sealed_envelope ); ?>" data-zq-source="<?php echo esc_attr( (string) $row->source ); ?>">
												<span class="zq-locked-pill">🔒 <?php esc_html_e( 'Protected — Unlock safe above to read', 'zubquant' ); ?></span>
											</div>
											<details style="margin-top:6px;font-size:11.5px;color:#646970;">
												<summary style="cursor:pointer;"><?php esc_html_e( 'Inspect Raw Post-Quantum Ciphertext', 'zubquant' ); ?></summary>
												<code style="word-break:break-all;display:block;margin-top:4px;padding:6px;background:#f6f7f7;"><?php echo esc_html( (string) $row->sealed_envelope ); ?></code>
											</details>
										</td>
										<td style="text-align:center;vertical-align:top;padding:10px 4px;">
											<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin:0;" data-zq-confirm="<?php /* translators: %s: vault entry ID */ echo esc_attr( sprintf( __( 'Delete entry #%s permanently?', 'zubquant' ), (string) $row->id ) ); ?>">
												<input type="hidden" name="action" value="zubquant_delete_entry" />
												<input type="hidden" name="entry_id" value="<?php echo esc_attr( (string) $row->id ); ?>" />
												<input type="hidden" name="zq_source" value="<?php echo esc_attr( $source_filter ); ?>" />
												<input type="hidden" name="zq_paged" value="<?php echo esc_attr( (string) $current_page ); ?>" />
												<?php wp_nonce_field( 'zubquant_delete_entry_nonce' ); ?>
												<button type="submit" class="zq-del-btn" title="<?php esc_attr_e( 'Delete this entry', 'zubquant' ); ?>">🗑️</button>
											</form>
										</td>
									</tr>
								<?php endforeach; ?>
							<?php endif; ?>
						</tbody>
					</table>

					<!-- VAULT PAGINATION BAR (SCALES TO HUNDREDS / THOUSANDS OF MESSAGES) -->
					<?php if ( $total_filtered_entries > 0 ) : ?>
						<?php
						$showing_from = $offset + 1;
						$showing_to   = min( $offset + $per_page, $total_filtered_entries );
						$base_page_args = array(
							'page'        => 'zubquant-vault',
							'zq_source'   => $source_filter,
							'zq_per_page' => $per_page,
							'zq_s'        => $search_query,
						);
						?>
						<div class="zq-pagination">
							<div>
								<?php
								echo esc_html(
									sprintf(
										/* translators: 1: first item number, 2: last item number, 3: total items */
										__( 'Showing %1$d–%2$d of %3$d protected entries', 'zubquant' ),
										$showing_from,
										$showing_to,
										$total_filtered_entries
									)
								);
								?>
							</div>
							<?php if ( $total_pages > 1 ) : ?>
								<div class="zq-page-links">
									<?php if ( $current_page > 1 ) : ?>
										<a class="zq-page-link" href="<?php echo esc_url( add_query_arg( array_merge( $base_page_args, array( 'zq_paged' => $current_page - 1 ) ), admin_url( 'admin.php' ) ) ); ?>">« <?php esc_html_e( 'Prev', 'zubquant' ); ?></a>
									<?php endif; ?>
									<?php for ( $p = 1; $p <= $total_pages; $p++ ) : ?>
										<?php if ( 1 === $p || $total_pages === $p || abs( $p - $current_page ) <= 2 ) : ?>
											<a class="zq-page-link <?php echo $p === $current_page ? 'zq-page-link--current' : ''; ?>" href="<?php echo esc_url( add_query_arg( array_merge( $base_page_args, array( 'zq_paged' => $p ) ), admin_url( 'admin.php' ) ) ); ?>">
												<?php echo esc_html( (string) $p ); ?>
											</a>
										<?php endif; ?>
									<?php endfor; ?>
									<?php if ( $current_page < $total_pages ) : ?>
										<a class="zq-page-link" href="<?php echo esc_url( add_query_arg( array_merge( $base_page_args, array( 'zq_paged' => $current_page + 1 ) ), admin_url( 'admin.php' ) ) ); ?>"><?php esc_html_e( 'Next', 'zubquant' ); ?> »</a>
									<?php endif; ?>
								</div>
							<?php endif; ?>
						</div>
					<?php endif; ?>
				</div>

				<?php do_action( 'zubquant_admin_after_vault_cards', $this ); ?>

			<?php elseif ( 'passwords' === $active_tab ) : ?>
				<!-- TAB 1 (DEFAULT): PASSWORD SEAL -->
				<div class="zq-box" style="border-left:4px solid #8b5cf6;">
					<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
						<h2 style="margin:0;">🔑 <?php esc_html_e( 'Password Seal (ML-DSA-65 signed)', 'zubquant' ); ?></h2>
						<span class="zq-summary-badge">
							<?php
							echo ! empty( $pass_stats['current_user_sealed'] )
								? '🟢 ' . esc_html__( 'Your account is sealed', 'zubquant' )
								: '⚡ ' . esc_html__( 'Your account is not sealed yet', 'zubquant' );
							?>
						</span>
					</div>

					<p style="margin:0 0 12px;color:#475569;font-size:13.5px;line-height:1.6;">
						<?php esc_html_e( 'ZubQuant keeps an ML-DSA-65 signed fingerprint of each account\'s WordPress password hash. When someone logs in, the fingerprint is checked. If the password hash was changed outside WordPress (for example by a direct database edit, or while ZubQuant was inactive), ZubQuant records a signed security alert in the audit log and re-seals the account.', 'zubquant' ); ?>
					</p>
					<p style="margin:0 0 16px;color:#475569;font-size:13.5px;line-height:1.6;">
						<?php esc_html_e( 'The seal never changes or replaces WordPress passwords and never blocks a login: WordPress alone decides whether a password is correct. Deactivating, deleting or reinstalling ZubQuant has no effect on anyone\'s ability to log in. Accounts are sealed automatically the next time each user logs in or changes their password.', 'zubquant' ); ?>
					</p>

					<div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(180px, 1fr));gap:12px;margin-bottom:18px;">
						<div style="background:#f0fdf4;border:1px solid #86efac;border-radius:10px;padding:14px 16px;">
							<div style="font-size:24px;font-weight:700;color:#166534;"><?php echo esc_html( (string) $pass_stats['sealed'] ); ?> / <?php echo esc_html( (string) $pass_stats['total'] ); ?></div>
							<div style="font-size:13px;font-weight:600;color:#15803d;"><?php esc_html_e( 'Sealed accounts', 'zubquant' ); ?></div>
						</div>
						<div style="background:#eff6ff;border:1px solid #bfdbfe;border-radius:10px;padding:14px 16px;">
							<div style="font-size:24px;font-weight:700;color:#1e40af;"><?php echo esc_html( (string) $pass_stats['unsealed'] ); ?></div>
							<div style="font-size:13px;font-weight:600;color:#1d4ed8;"><?php esc_html_e( 'Not sealed yet', 'zubquant' ); ?></div>
							<div style="font-size:11.5px;color:#1e40af;opacity:0.85;"><?php esc_html_e( 'Sealed at their next login', 'zubquant' ); ?></div>
						</div>
						<div style="background:<?php echo $pass_stats['alerts_30d'] > 0 ? '#fef2f2' : '#f8fafc'; ?>;border:1px solid <?php echo $pass_stats['alerts_30d'] > 0 ? '#fecaca' : '#e2e8f0'; ?>;border-radius:10px;padding:14px 16px;">
							<div style="font-size:24px;font-weight:700;color:<?php echo $pass_stats['alerts_30d'] > 0 ? '#991b1b' : '#475569'; ?>;"><?php echo esc_html( (string) $pass_stats['alerts_30d'] ); ?></div>
							<div style="font-size:13px;font-weight:600;color:<?php echo $pass_stats['alerts_30d'] > 0 ? '#b91c1c' : '#475569'; ?>;"><?php esc_html_e( 'Seal alerts (last 30 days)', 'zubquant' ); ?></div>
							<div style="font-size:11.5px;color:#64748b;"><a href="<?php echo esc_url( admin_url( 'admin.php?page=zubquant-audit' ) ); ?>"><?php esc_html_e( 'View in the audit log', 'zubquant' ); ?></a></div>
						</div>
						<?php if ( $pass_stats['legacy_phpass'] > 0 ) : ?>
							<div style="background:#fffbeb;border:1px solid #fde68a;border-radius:10px;padding:14px 16px;">
								<div style="font-size:24px;font-weight:700;color:#92400e;"><?php echo esc_html( (string) $pass_stats['legacy_phpass'] ); ?></div>
								<div style="font-size:13px;font-weight:600;color:#92400e;"><?php esc_html_e( 'Older phpass password hashes', 'zubquant' ); ?></div>
								<div style="font-size:11.5px;color:#92400e;"><?php esc_html_e( 'WordPress 6.8 and later upgrades these automatically at the next login.', 'zubquant' ); ?></div>
							</div>
						<?php endif; ?>
					</div>

					<?php if ( isset( $_GET['pass_upgraded'] ) ) : // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>
						<div style="margin-bottom:14px;padding:12px 16px;background:#dcfce7;border:1px solid #86efac;border-radius:8px;color:#166534;font-weight:600;font-size:13.5px;">
							✅ <?php esc_html_e( 'Your account is now sealed.', 'zubquant' ); ?>
						</div>
					<?php endif; ?>

					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="background:#f8fafc;border:1px solid #cbd5e1;border-radius:10px;padding:16px 20px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">
						<input type="hidden" name="action" value="zubquant_upgrade_my_password" />
						<?php wp_nonce_field( 'zubquant_upgrade_my_password_nonce' ); ?>
						<div>
							<strong style="color:#0f172a;font-size:14px;">
								<?php
								echo ! empty( $pass_stats['current_user_sealed'] )
									? esc_html__( 'Refresh the seal on your account', 'zubquant' )
									: esc_html__( 'Seal your account now', 'zubquant' );
								?>
							</strong>
							<span style="display:block;font-size:12.5px;color:#64748b;margin-top:2px;">
								<?php esc_html_e( 'Signs a fingerprint of your current password hash. Your password itself is not needed and is not changed.', 'zubquant' ); ?>
							</span>
						</div>
						<button type="submit" class="button button-primary">
							🛡️ <?php esc_html_e( 'Seal My Account', 'zubquant' ); ?>
						</button>
					</form>
				</div>

			<?php elseif ( 'audit' === $active_tab ) : ?>
				<!-- TAB 3: TAMPER-PROOF SECURITY & INTRUSION AUDIT LOG -->
				<div class="zq-box" style="border-left:4px solid #10b981;">
					<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:14px;">
						<div>
							<h2 style="margin:0 0 4px;">🛡️ <?php esc_html_e( 'Signed Security Audit Log (ML-DSA-65)', 'zubquant' ); ?></h2>
							<p style="margin:0;color:#475569;font-size:13.5px;">
								<?php esc_html_e( 'Signs and hash-chains administrator logins, failed logins, new users, role changes, plugin activations and deactivations, and Password Seal alerts. Signatures make edits to existing entries detectable; someone with full database and server access can still delete entries or the signing key, so keep off-site backups of the log.', 'zubquant' ); ?>
							</p>
						</div>
						<button type="button" class="button button-primary" id="zq-verify-audit-btn">
							✅ <?php esc_html_e( 'Verify All ML-DSA-65 Signatures in Browser', 'zubquant' ); ?>
						</button>
					</div>

					<table class="widefat striped" style="border-radius:8px;overflow:hidden;">
						<thead>
							<tr>
								<th style="width:46px;"><?php esc_html_e( 'ID', 'zubquant' ); ?></th>
								<th style="width:160px;"><?php esc_html_e( 'Event', 'zubquant' ); ?></th>
								<th style="width:140px;"><?php esc_html_e( 'SHA3-256 Chain', 'zubquant' ); ?></th>
								<th><?php esc_html_e( 'ML-DSA-65 Signature / Verified Payload', 'zubquant' ); ?></th>
								<th style="width:140px;"><?php esc_html_e( 'Timestamp', 'zubquant' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php if ( empty( $audits ) ) : ?>
								<tr><td colspan="5"><?php esc_html_e( 'No audit events recorded yet.', 'zubquant' ); ?></td></tr>
							<?php else : ?>
								<?php foreach ( $audits as $audit ) : ?>
									<tr>
										<td><strong>#<?php echo esc_html( (string) $audit->id ); ?></strong></td>
										<td><code><?php echo esc_html( (string) $audit->event_type ); ?></code></td>
										<td><code><?php echo esc_html( substr( (string) $audit->prev_hash, 0, 14 ) . '...' ); ?></code></td>
										<td>
											<code class="zq-audit-cell" data-token="<?php echo esc_attr( (string) $audit->signed_token ); ?>" style="word-break:break-all;">
												<?php echo esc_html( substr( (string) $audit->signed_token, 0, 56 ) . '...' ); ?>
											</code>
										</td>
										<td><?php echo esc_html( (string) $audit->created_at ); ?></td>
									</tr>
								<?php endforeach; ?>
							<?php endif; ?>
						</tbody>
					</table>

					<?php if ( $total_audits > 0 ) : ?>
						<?php
						$audit_from = $audit_offset + 1;
						$audit_to   = min( $audit_offset + $audit_per_page, $total_audits );
						?>
						<div class="zq-pagination">
							<div>
								<?php
								echo esc_html(
									sprintf(
										/* translators: 1: first audit item, 2: last audit item, 3: total audit items */
										__( 'Showing %1$d–%2$d of %3$d signed audit events', 'zubquant' ),
										$audit_from,
										$audit_to,
										$total_audits
									)
								);
								?>
							</div>
							<?php if ( $total_audit_pages > 1 ) : ?>
								<div class="zq-page-links">
									<?php if ( $audit_page > 1 ) : ?>
										<a class="zq-page-link" href="<?php echo esc_url( add_query_arg( array( 'page' => 'zubquant-audit', 'zq_audit_paged' => $audit_page - 1 ), admin_url( 'admin.php' ) ) ); ?>">« <?php esc_html_e( 'Prev', 'zubquant' ); ?></a>
									<?php endif; ?>
									<?php for ( $ap = 1; $ap <= $total_audit_pages; $ap++ ) : ?>
										<?php if ( 1 === $ap || $total_audit_pages === $ap || abs( $ap - $audit_page ) <= 2 ) : ?>
											<a class="zq-page-link <?php echo $ap === $audit_page ? 'zq-page-link--current' : ''; ?>" href="<?php echo esc_url( add_query_arg( array( 'page' => 'zubquant-audit', 'zq_audit_paged' => $ap ), admin_url( 'admin.php' ) ) ); ?>">
												<?php echo esc_html( (string) $ap ); ?>
											</a>
										<?php endif; ?>
									<?php endfor; ?>
									<?php if ( $audit_page < $total_audit_pages ) : ?>
										<a class="zq-page-link" href="<?php echo esc_url( add_query_arg( array( 'page' => 'zubquant-audit', 'zq_audit_paged' => $audit_page + 1 ), admin_url( 'admin.php' ) ) ); ?>"><?php esc_html_e( 'Next', 'zubquant' ); ?> »</a>
									<?php endif; ?>
								</div>
							<?php endif; ?>
						</div>
					<?php endif; ?>
				</div>

			<?php elseif ( 'settings' === $active_tab ) : ?>
				<!-- TAB 4: GUIDE & CRYPTOGRAPHIC KEY SETTINGS -->
				<div class="zq-box">
					<h2 style="margin:0 0 12px;">⚙️ <?php esc_html_e( 'Advanced & Cryptographic Key Settings (For Developers & Security Auditors)', 'zubquant' ); ?></h2>
					<?php if ( isset( $_GET['key_error'] ) ) : // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>
						<div class="notice notice-error inline"><p><?php esc_html_e( 'Nothing was saved: the public key is not a complete ZubQuant public key (zpq1_pub_…). Paste the full key or run the setup wizard again.', 'zubquant' ); ?></p></div>
					<?php endif; ?>
					<p style="color:#50575e;">
						<strong><?php esc_html_e( 'Active Cryptographic Suite:', 'zubquant' ); ?></strong>
						<code>X-Wing hybrid KEM, IETF draft (ML-KEM-768 per FIPS 203 + X25519 per RFC 7748)</code> + <code>HKDF-SHA256</code> + <code>AES-256-GCM</code> |
						<strong><?php esc_html_e( 'Audit Signatures:', 'zubquant' ); ?></strong>
						<code>ML-DSA-65 per FIPS 204 + SHA3-256 chain</code>
					</p>

					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
						<input type="hidden" name="action" value="zubquant_save_keys" />
						<?php wp_nonce_field( 'zubquant_save_keys_nonce' ); ?>
						<table class="form-table">
							<tr>
								<th scope="row"><?php esc_html_e( 'Public Encapsulation Key (zpq1_pub_)', 'zubquant' ); ?></th>
								<td>
									<input type="text" name="zubquant_public_key" id="zq-public-key" value="<?php echo esc_attr( $public_key ); ?>" class="large-text code" />
									<p class="description"><?php esc_html_e( 'Safe to store on the server. Used by PHP to encapsulate incoming form submissions into X-Wing (ML-KEM-768 + X25519) capsules.', 'zubquant' ); ?></p>
								</td>
							</tr>
							<tr>
								<th scope="row"><?php esc_html_e( 'PBKDF2-AES256GCM Locked Private Key Vault', 'zubquant' ); ?></th>
								<td>
									<input type="text" name="zubquant_locked_private_key" id="zq-locked-private-key" value="<?php echo esc_attr( $locked_private_key ); ?>" class="large-text code" />
									<p class="description"><?php esc_html_e( 'Encrypted with your Master Safe Password (PBKDF2-HMAC-SHA256, 600,000 iterations + AES-256-GCM). Leave blank for Strict Air-Gapped Mode.', 'zubquant' ); ?></p>
								</td>
							</tr>
							<tr>
								<th scope="row"><?php esc_html_e( 'ML-DSA-65 Audit Verification Key (zpq1_mldsa_vfy_)', 'zubquant' ); ?></th>
								<td>
									<input type="text" id="zq-audit-verify-key" value="<?php echo esc_attr( $verify_key ); ?>" class="large-text code" readonly />
									<p class="description"><?php esc_html_e( 'Public ML-DSA-65 (FIPS 204) key used to verify the audit log signatures.', 'zubquant' ); ?></p>
								</td>
							</tr>
							<tr>
								<th scope="row"><?php esc_html_e( 'When ZubQuant is deleted', 'zubquant' ); ?></th>
								<td>
									<input type="hidden" name="zubquant_settings_form" value="1" />
									<label>
										<input type="checkbox" name="zubquant_delete_data_on_uninstall" value="1" <?php checked( '1', (string) get_option( 'zubquant_delete_data_on_uninstall', '0' ) ); ?> />
										<?php esc_html_e( 'Also delete the vault and audit log tables (all sealed entries and signed log rows).', 'zubquant' ); ?>
									</label>
									<p class="description"><?php esc_html_e( 'Settings, keys, password seals and the sample page are always removed. Leave this unticked to keep your sealed entries in the database; you can still open them later with your Emergency Recovery Key.', 'zubquant' ); ?></p>
								</td>
							</tr>
						</table>
						<p>
							<?php submit_button( __( 'Update Advanced Key Settings', 'zubquant' ), 'secondary', 'submit', false ); ?>
							<a href="<?php echo esc_url( admin_url( 'admin.php?page=zubquant&setup_wizard=1' ) ); ?>" class="button" style="margin-left:8px;" data-zq-confirm="<?php esc_attr_e( 'Running the wizard again creates a NEW key pair. Entries sealed with your current key can then only be opened with your current Emergency Recovery Kit. Continue?', 'zubquant' ); ?>">
								<?php esc_html_e( 'Re-run Guided Setup Wizard', 'zubquant' ); ?>
							</a>
						</p>
					</form>
				</div>
			<?php elseif ( 'pro' === $active_tab ) : ?>
				<?php if ( has_action( 'zubquant_admin_render_pro_tab' ) ) : ?>
					<?php do_action( 'zubquant_admin_render_pro_tab', $this ); ?>
				<?php else : ?>
					<?php $this->render_pro_suite_preview(); ?>
				<?php endif; ?>
			<?php endif; ?>

			<?php if ( $show_wizard || 'settings' === $active_tab ) : ?>
			<!-- EDUCATIONAL SECTION + ANIMATED FLOWCHART INFOGRAPHIC -->
			<details class="zq-advanced" open style="border-left:4px solid #2563eb;">
				<summary>
					<span>📘 <?php esc_html_e( 'How ZubQuant protects your data', 'zubquant' ); ?></span>
					<span class="zq-summary-badge"><?php esc_html_e( 'Toggle Guide ▾', 'zubquant' ); ?></span>
				</summary>
				<div style="margin-top:16px;">
					<div class="zq-edu-grid">
						<div class="zq-edu-card">
							<h4>🤔 <?php esc_html_e( '1. What is ZubQuant?', 'zubquant' ); ?></h4>
							<p><?php esc_html_e( 'ZubQuant encrypts sensitive form submissions with your site\'s public key before they are stored, so your database only holds sealed capsules that you open in your own browser.', 'zubquant' ); ?></p>
						</div>
						<div class="zq-edu-card zq-danger">
							<h4>⚠️ <?php esc_html_e( '2. The "Harvest Now, Decrypt Later" Threat', 'zubquant' ); ?></h4>
							<p><?php esc_html_e( 'Attackers can copy encrypted data today and keep it until future quantum computers can break the classical encryption (RSA/ECC) protecting it. Information that must stay private for years benefits from post-quantum encryption now.', 'zubquant' ); ?></p>
						</div>
						<div class="zq-edu-card zq-safe">
							<h4>🛡️ <?php esc_html_e( '3. How ZubQuant protects stored data', 'zubquant' ); ?></h4>
							<div class="zq-safe-pillars">
								<div class="zq-safe-pillar">
									<strong>🔒 <?php esc_html_e( 'Shield A: Public-key drop-box', 'zubquant' ); ?></strong>
									<?php esc_html_e( 'The server stores only the public (locking) key and your private key locked with your Master Password. Someone who steals the database and wp-config.php still needs your Master Password or Emergency Recovery Key to open the entries ZubQuant sealed.', 'zubquant' ); ?>
								</div>
								<div class="zq-safe-pillar">
									<strong>⚛️ <?php esc_html_e( 'Shield B: Post-quantum algorithms (FIPS 203 and FIPS 204)', 'zubquant' ); ?></strong>
									<?php esc_html_e( 'Uses the hybrid X-Wing KEM (ML-KEM-768 + X25519) with AES-256-GCM, and ML-DSA-65 signatures. These are open implementations of the NIST algorithms, not a CMVP-validated cryptographic module.', 'zubquant' ); ?>
								</div>
							</div>
						</div>
					</div>

				</div>
			</details>
			<?php endif; ?>
				</div><!-- /.zq-layout__main -->

				<aside class="zq-layout__side">
					<div class="zq-rail-card">
						<p class="zq-rail-card__eyebrow"><?php esc_html_e( 'How to use', 'zubquant' ); ?></p>
						<ol class="zq-rail-card__steps">
							<li><?php esc_html_e( 'Set your Master Safe Password in the 60-second setup wizard.', 'zubquant' ); ?></li>
							<li><?php esc_html_e( 'Accounts are sealed automatically at their next login. You can seal your own account now on the 🔑 Password Seal tab.', 'zubquant' ); ?></li>
							<li>
								<strong><?php esc_html_e( 'Using CF7, WPForms, Elementor, Ninja, or Fluent?', 'zubquant' ); ?></strong>
								<?php esc_html_e( 'New submissions are also sealed into 📬 Vault & Messages. The form plugin may still keep its own copy or send it by email.', 'zubquant' ); ?>
							</li>
							<li>
								<strong><?php esc_html_e( 'Want a Browser-Encrypted E2EE Form?', 'zubquant' ); ?></strong>
								<?php esc_html_e( 'Paste this shortcode on any page to encrypt messages in the visitor\'s browser before they ever reach your server:', 'zubquant' ); ?><br />
								<button type="button" class="zq-shortcode-badge" data-zq-copy="[zubquant_secure_form]" title="<?php esc_attr_e( 'Click to copy shortcode', 'zubquant' ); ?>">
									<span>[zubquant_secure_form]</span>
									<span class="zq-shortcode-badge__hint"><?php esc_html_e( 'Copy', 'zubquant' ); ?></span>
								</button>
							</li>
						</ol>
						<p class="zq-rail-card__actions" style="margin-top:12px;">
							<a class="zq-rail-card__link" href="<?php echo esc_url( 'https://wp.zubaer.com/zubquant/' ); ?>" target="_blank" rel="noopener noreferrer">
								<?php esc_html_e( 'Full Documentation & FAQ ↗', 'zubquant' ); ?>
							</a>
						</p>
					</div>

					<div class="zq-rail-card zq-rail-card--hire">
						<p class="zq-rail-card__eyebrow"><?php esc_html_e( 'Custom development', 'zubquant' ); ?></p>
						<h2 class="zq-rail-card__title"><?php esc_html_e( 'Need something tailored?', 'zubquant' ); ?></h2>
						<p class="zq-rail-card__text">
							<?php esc_html_e( 'I build WordPress plugins, Post-Quantum security integrations, Laravel/Node architectures, and AI workflows for agencies and product teams. If you need custom compliance, E2EE portals, or enterprise integration, get in touch.', 'zubquant' ); ?>
						</p>
						<p class="zq-rail-card__byline">
							<?php esc_html_e( 'Md. Zubaer Ahammed', 'zubquant' ); ?>
						</p>
						<p class="zq-rail-card__actions">
							<a class="button button-primary zq-rail-card__cta" href="<?php echo esc_url( $contact_url ); ?>" target="_blank" rel="noopener noreferrer">
								<?php esc_html_e( 'Hire me for custom work', 'zubquant' ); ?>
							</a>
							<a class="zq-rail-card__link" href="<?php echo esc_url( $site_url ); ?>" target="_blank" rel="noopener noreferrer">
								<?php esc_html_e( 'zubaer.com', 'zubquant' ); ?>
							</a>
						</p>
					</div>

					<div class="zq-rail-card">
						<p class="zq-rail-card__eyebrow"><?php esc_html_e( 'Upgrade & Support', 'zubquant' ); ?></p>
						<h2 class="zq-rail-card__title"><?php esc_html_e( 'Get ZubQuant Pro or Support', 'zubquant' ); ?></h2>
						<p class="zq-rail-card__text">
							<?php esc_html_e( 'Need WooCommerce order sealing, encrypted file drop-boxes, multi-admin access, or automated .zpq1 quantum backups? Get ZubQuant Pro ($49) on Patreon Shop, or support ongoing free development.', 'zubquant' ); ?>
						</p>
						<p class="zq-rail-card__actions">
							<a class="button button-primary zq-rail-card__cta" href="<?php echo esc_url( $pro_url ); ?>" target="_blank" rel="noopener noreferrer">
								<?php esc_html_e( 'Get ZubQuant Pro ($49) ↗', 'zubquant' ); ?>
							</a>
							<a class="zq-rail-card__link" href="<?php echo esc_url( $donate_url ); ?>" target="_blank" rel="noopener noreferrer">
								<?php esc_html_e( 'Support on Patreon', 'zubquant' ); ?>
							</a>
						</p>
					</div>
				</aside>
			</div><!-- /.zq-layout -->
		</div>
		<?php
	}

	/**
	 * Information page about the separate ZubQuant Pro add-on. It only describes the add-on and links to it;
	 * the free plugin contains no Pro code and nothing in the free plugin is locked or limited.
	 */
	public function render_pro_suite_preview(): void {
		$pro_url  = (string) apply_filters( 'zubquant_pro_shop_url', 'https://www.patreon.com/Zubaer/posts/zubquant-pro-e-0-174534260' );
		$features = array(
			__( 'WooCommerce: seal customer checkout details into the vault.', 'zubquant' ),
			__( 'Encrypted file drop-box: visitors upload files that are encrypted in their browser.', 'zubquant' ),
			__( 'Delegated access: give team members their own way to open the vault.', 'zubquant' ),
			__( 'Scheduled encrypted .zpq1 backups of the vault and audit log.', 'zubquant' ),
			__( 'Signed webhook (SIEM) notifications and signed compliance reports.', 'zubquant' ),
		);
		?>
		<div class="zq-box">
			<h2 style="margin:0 0 8px;">💎 <?php esc_html_e( 'ZubQuant Pro (separate add-on)', 'zubquant' ); ?></h2>
			<p style="color:#475569;margin:0 0 12px;max-width:720px;line-height:1.55;">
				<?php esc_html_e( 'Everything in this free plugin works fully on its own. ZubQuant Pro is a separate paid add-on for sites that also need the features below.', 'zubquant' ); ?>
			</p>
			<ul style="list-style:disc;margin:0 0 16px 20px;color:#334155;line-height:1.7;">
				<?php foreach ( $features as $feature ) : ?>
					<li><?php echo esc_html( $feature ); ?></li>
				<?php endforeach; ?>
			</ul>
			<a class="button button-primary" href="<?php echo esc_url( $pro_url ); ?>" target="_blank" rel="noopener noreferrer">
				<?php esc_html_e( 'Learn more about ZubQuant Pro ↗', 'zubquant' ); ?>
			</a>
		</div>
		<?php
	}
}

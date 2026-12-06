<?php
/**
 * Uninstall handler for ZubQuant.
 *
 * Removes settings, keys, password seals, transients and the sample page on every site. The two
 * custom tables (sealed vault entries and the signed audit log) are dropped only when the admin
 * ticked "Also delete the vault and audit log tables" in Guide & Key Settings.
 *
 * Deleting ZubQuant never affects WordPress passwords: the Password Seal only ever stored a signed
 * fingerprint in user meta and never changed wp_users.user_pass.
 *
 * @package ZubQuantWP
 */

declare(strict_types=1);

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

/**
 * Remove ZubQuant data for the current site.
 */
function zubquant_uninstall_site(): void {
	global $wpdb;

	$drop_tables  = '1' === (string) get_option( 'zubquant_delete_data_on_uninstall', '0' );
	$demo_page_id = (int) get_option( 'zubquant_demo_page_id', 0 );

	if ( $demo_page_id > 0 ) {
		$demo_page = get_post( $demo_page_id );
		if ( $demo_page && 'page' === $demo_page->post_type && has_shortcode( (string) $demo_page->post_content, 'zubquant_secure_form' ) ) {
			wp_delete_post( $demo_page_id, true );
		}
	}

	foreach ( array(
		'zubquant_version',
		'zubquant_public_key',
		'zubquant_locked_private_key',
		'zubquant_audit_verify_key',
		'zubquant_audit_signing_key',
		'zubquant_audit_key_check',
		'zubquant_hmac_secret',
		'zubquant_demo_page_id',
		'zubquant_delete_data_on_uninstall',
	) as $zubquant_option ) {
		delete_option( $zubquant_option );
	}

	// Password seals are stored per site under the site's table prefix.
	delete_metadata( 'user', 0, $wpdb->get_blog_prefix() . 'zubquant_pass_seal', '', true );

	// Rate-limit transients (failed-login and public-form counters).
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
	$wpdb->query(
		$wpdb->prepare(
			"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
			$wpdb->esc_like( '_transient_zubquant_' ) . '%',
			$wpdb->esc_like( '_transient_timeout_zubquant_' ) . '%'
		)
	);

	if ( $drop_tables ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange
		$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}zubquant_vault" );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange
		$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}zubquant_audit_log" );
	}
}

if ( is_multisite() ) {
	foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $zubquant_site_id ) {
		switch_to_blog( (int) $zubquant_site_id );
		zubquant_uninstall_site();
		restore_current_blog();
	}
} else {
	zubquant_uninstall_site();
}

// User meta from ZubQuant 1.0.x (network-wide keys, no longer used).
foreach ( array( '_zubquant_pqc_pass_hash', '_zubquant_pqc_pass_algo', '_zubquant_pqc_pass_updated', '_zubquant_pqc_pass_sig' ) as $zubquant_meta_key ) {
	delete_metadata( 'user', 0, $zubquant_meta_key, '', true );
}

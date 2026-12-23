<?php
/**
 * Uninstall: remove every option this plugin saved.
 *
 * @package AuthFix_Email_Authentication_Check
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'authfix_eac_last_result' );

if ( is_multisite() ) {
	$authfix_eac_sites = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);
	foreach ( $authfix_eac_sites as $authfix_eac_site_id ) {
		switch_to_blog( (int) $authfix_eac_site_id );
		delete_option( 'authfix_eac_last_result' );
		restore_current_blog();
	}
}

<?php
/**
 * Plugin Name:       AuthFix: Email Authentication Check
 * Description:       Check your domain's MX, SPF, DKIM, and DMARC records from WP Admin. DNS lookups run on your own server; the plugin makes no HTTP requests to AuthFix or other web services.
 * Version:           1.0.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            AuthFix
 * Author URI:        https://authfix.app
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       authfix-email-authentication-check
 *
 * Copyright (C) 2026 AuthFix.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2 of the License, or (at your option)
 * any later version.
 *
 * @package AuthFix_Email_Authentication_Check
 */

defined( 'ABSPATH' ) || exit;

define( 'AUTHFIX_EAC_VERSION', '1.0.0' );
define( 'AUTHFIX_EAC_FILE', __FILE__ );

require_once __DIR__ . '/includes/class-authfix-dns-resolver.php';
require_once __DIR__ . '/includes/class-authfix-checker.php';

if ( is_admin() ) {
	require_once __DIR__ . '/includes/class-authfix-admin.php';
	$authfix_eac_admin = new AuthFix_Admin( new AuthFix_Checker() );
	$authfix_eac_admin->register();
}

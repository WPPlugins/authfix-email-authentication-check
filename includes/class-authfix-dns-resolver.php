<?php
/**
 * Local DNS resolver built on PHP's dns_get_record().
 *
 * @package AuthFix_Email_Authentication_Check
 */

defined( 'ABSPATH' ) || exit;

/**
 * Looks up DNS records with this server's own resolver. No HTTP requests.
 */
class AuthFix_DNS_Resolver {

	/**
	 * Whether dns_get_record() can be used on this server.
	 *
	 * @return bool
	 */
	public function is_available() {
		return function_exists( 'dns_get_record' ) && defined( 'DNS_TXT' ) && defined( 'DNS_MX' );
	}

	/**
	 * TXT strings at a name. Multi-string TXT records are joined.
	 *
	 * @param string $name DNS name.
	 * @return string[]|false Records (empty when none exist), or false when the lookup failed.
	 */
	public function txt( $name ) {
		$records = $this->query( $name, DNS_TXT );
		if ( false === $records ) {
			return false;
		}
		$out = array();
		foreach ( $records as $record ) {
			if ( ! isset( $record['type'] ) || 'TXT' !== $record['type'] ) {
				continue;
			}
			if ( isset( $record['entries'] ) && is_array( $record['entries'] ) ) {
				$out[] = implode( '', $record['entries'] );
			} elseif ( isset( $record['txt'] ) ) {
				$out[] = (string) $record['txt'];
			}
		}
		return $out;
	}

	/**
	 * MX records at a name as "priority host" strings.
	 *
	 * @param string $name DNS name.
	 * @return string[]|false Records, or false when the lookup failed.
	 */
	public function mx( $name ) {
		$records = $this->query( $name, DNS_MX );
		if ( false === $records ) {
			return false;
		}
		$out = array();
		foreach ( $records as $record ) {
			if ( ! isset( $record['type'] ) || 'MX' !== $record['type'] ) {
				continue;
			}
			$target = isset( $record['target'] ) ? (string) $record['target'] : '';
			$out[]  = ( isset( $record['pri'] ) ? (int) $record['pri'] : 0 ) . ' ' . ( '' === $target ? '.' : $target );
		}
		return $out;
	}

	/**
	 * Whether a name has any A, AAAA or NS records.
	 *
	 * @param string $name DNS name.
	 * @return bool
	 */
	public function exists( $name ) {
		$records = $this->query( $name, DNS_A | DNS_AAAA | DNS_NS );
		return false === $records || ! empty( $records );
	}

	/**
	 * Run dns_get_record().
	 *
	 * @param string $name DNS name.
	 * @param int    $type DNS_* constant.
	 * @return array|false
	 */
	protected function query( $name, $type ) {
		if ( ! $this->is_available() ) {
			return false;
		}
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- dns_get_record() raises E_WARNING on SERVFAIL or timeout; the false return value is handled by the caller.
		$records = @dns_get_record( $name, $type );
		return is_array( $records ) ? $records : false;
	}
}

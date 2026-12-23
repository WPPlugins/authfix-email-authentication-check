<?php
/**
 * Email authentication checker: MX, SPF, DKIM and DMARC rules and 0-100 scoring.
 *
 * Ported from the AuthFix checker rules used on authfix.app. Every lookup goes
 * through AuthFix_DNS_Resolver, which uses PHP's dns_get_record() on this
 * server. Nothing in this class makes HTTP requests.
 *
 * @package AuthFix_Email_Authentication_Check
 */

defined( 'ABSPATH' ) || exit;

/**
 * Runs the MX, SPF, DKIM and DMARC checks and scores the result.
 */
class AuthFix_Checker {

	/**
	 * RFC 7208 section 4.6.4 DNS lookup limit.
	 */
	const SPF_LOOKUP_LIMIT = 10;

	/**
	 * Maximum include/redirect nesting depth.
	 */
	const SPF_MAX_DEPTH = 20;

	/**
	 * Maximum nested SPF TXT fetches per check.
	 */
	const SPF_MAX_NESTED_FETCHES = 40;

	/**
	 * Seconds allowed for nested SPF lookups before the result is marked incomplete.
	 */
	const TIME_BUDGET = 20.0;

	/**
	 * Fixed DKIM selectors probed on every check (same order as authfix.app).
	 */
	const COMMON_DKIM_SELECTORS = array( 'default', 'google', 'selector1', 'selector2', 'k1', 'mail', 's1', 'dkim', 'zoho', 'zmail', 'resend', 'mandrill', 'smtp', 's2', 'hs1', 'hs2', 'kl', 'kl2', 'scph' );

	/**
	 * Reserved and private-use TLDs that cannot be checked for public mail.
	 */
	const RESERVED_TLDS = array( 'alt', 'arpa', 'corp', 'example', 'home', 'internal', 'intranet', 'invalid', 'lan', 'local', 'localdomain', 'localhost', 'onion', 'private', 'test' );

	/**
	 * SPF mechanisms that cost one DNS lookup.
	 */
	const LOOKUP_MECHANISMS = array( 'include', 'a', 'mx', 'ptr', 'exists' );

	/**
	 * Every SPF mechanism defined by RFC 7208.
	 */
	const KNOWN_MECHANISMS = array( 'all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists' );

	/**
	 * SPF issues that cost the full SPF penalty.
	 */
	const SPF_BROKEN_ISSUES = array( 'missing', 'multiple', 'plusall', 'lookups', 'loop', 'syntax', 'broken' );

	/**
	 * DNS resolver.
	 *
	 * @var AuthFix_DNS_Resolver
	 */
	private $resolver;

	/**
	 * Unix time (float) after which nested lookups stop.
	 *
	 * @var float
	 */
	private $deadline = 0.0;

	/**
	 * Constructor.
	 *
	 * @param AuthFix_DNS_Resolver|null $resolver Resolver, mainly for tests.
	 */
	public function __construct( $resolver = null ) {
		$this->resolver = $resolver ? $resolver : new AuthFix_DNS_Resolver();
	}

	/**
	 * Whether this server can run DNS lookups.
	 *
	 * @return bool
	 */
	public function dns_available() {
		return $this->resolver->is_available();
	}

	/**
	 * Run a full check.
	 *
	 * @param string $domain_input   Domain typed by the admin.
	 * @param string $selector_input Optional custom DKIM selector.
	 * @return array{ok: bool, code?: string, error?: string, result?: array}
	 */
	public function check( $domain_input, $selector_input = '' ) {
		if ( ! $this->resolver->is_available() ) {
			return self::error( 'dns_unavailable', __( 'This server has disabled the PHP dns_get_record() function, so DNS records cannot be looked up here.', 'authfix-email-authentication-check' ) );
		}

		$domain = self::normalize_domain( $domain_input );
		if ( null === $domain ) {
			return self::error( 'invalid_domain', __( 'Enter a valid domain like yourstore.com.', 'authfix-email-authentication-check' ) );
		}

		$selector = null;
		if ( '' !== trim( (string) $selector_input ) ) {
			$selector = self::normalize_selector( $selector_input );
			if ( null === $selector ) {
				return self::error( 'invalid_selector', __( "That DKIM selector isn't a valid DNS label. Use letters, numbers, and hyphens only.", 'authfix-email-authentication-check' ) );
			}
		}

		$dns_failure    = self::error( 'dns_failure', __( "We couldn't complete the DNS lookup. Please try again in a moment.", 'authfix-email-authentication-check' ) );
		$this->deadline = microtime( true ) + self::TIME_BUDGET;

		$selectors = self::COMMON_DKIM_SELECTORS;
		if ( null !== $selector && ! in_array( $selector, $selectors, true ) ) {
			$selectors[] = $selector;
		}

		$mx_raw    = $this->resolver->mx( $domain );
		$txt_raw   = $this->resolver->txt( $domain );
		$dmarc_raw = $this->resolver->txt( '_dmarc.' . $domain );
		if ( false === $mx_raw || false === $txt_raw || false === $dmarc_raw ) {
			return $dns_failure;
		}

		$probes   = array();
		$failures = 0;
		foreach ( $selectors as $name ) {
			$records = $this->resolver->txt( $name . '._domainkey.' . $domain );
			if ( false === $records ) {
				++$failures;
				$records = array();
			}
			$probes[] = array(
				'selector' => $name,
				'records'  => $records,
			);
		}
		if ( count( $selectors ) === $failures ) {
			return $dns_failure;
		}

		$spf_analysis = $this->analyze_spf( $domain, $txt_raw );
		$mx           = self::analyze_mx( $mx_raw );
		$spf          = self::spf_check_from_analysis( $spf_analysis );
		$dkim         = self::analyze_dkim( $probes, $selector );
		if ( 'pass' !== $dkim['status'] && $failures > 0 ) {
			return $dns_failure;
		}
		$dmarc = self::dmarc_check( self::analyze_dmarc( $dmarc_raw ), $domain );

		$incomplete = $spf_analysis['transient'];
		$not_found  = empty( $mx_raw ) && empty( $txt_raw ) && empty( $dmarc_raw ) && ! $this->resolver->exists( $domain );

		if ( empty( $dkim['valid_selectors'] ) && self::is_protected_non_sender( $mx, $spf, $dmarc, $incomplete, $not_found ) ) {
			$dkim['status']  = 'pass';
			$dkim['title']   = __( 'No DKIM Needed', 'authfix-email-authentication-check' );
			$dkim['message'] = __( 'No DKIM key is published. This domain does not send email, so there is no message to sign.', 'authfix-email-authentication-check' );
		}

		$scored = self::score(
			array(
				'spf_issue'    => $spf['issue'],
				'dkim_status'  => $dkim['status'],
				'dmarc_status' => $dmarc['status'],
				'dmarc_issue'  => $dmarc['issue'],
				'dmarc_rua'    => $dmarc['has_rua'],
				'dmarc_exists' => 'missing' !== $dmarc['issue'] && 'malformed' !== $dmarc['issue'],
			)
		);

		return array(
			'ok'     => true,
			'result' => array(
				'version'    => 1,
				'domain'     => $domain,
				'selector'   => $selector,
				'checked_at' => time(),
				'score'      => $scored['score'],
				'band'       => $incomplete ? 'yellow' : $scored['band'],
				'incomplete' => $incomplete,
				'not_found'  => $not_found,
				'penalties'  => $scored['penalties'],
				'mx'         => $mx,
				'spf'        => $spf,
				'dkim'       => $dkim,
				'dmarc'      => $dmarc,
			),
		);
	}

	/**
	 * Build an error outcome.
	 *
	 * @param string $code    Machine code.
	 * @param string $message Message for the admin.
	 * @return array
	 */
	private static function error( $code, $message ) {
		return array(
			'ok'    => false,
			'code'  => $code,
			'error' => $message,
		);
	}

	/**
	 * Whether nested lookups may still run.
	 *
	 * @return bool
	 */
	private function within_budget() {
		return microtime( true ) < $this->deadline;
	}

	/*
	 * ------------------------------------------------------------------
	 * Domain and selector normalization.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Strip scheme, www, path, query, hash and port; lowercase; convert IDN to
	 * punycode; reject IP literals, localhost and reserved TLDs.
	 *
	 * @param mixed $input Raw input.
	 * @return string|null Normalized domain or null when invalid.
	 */
	public static function normalize_domain( $input ) {
		if ( ! is_string( $input ) ) {
			return null;
		}
		$value = trim( $input );
		$value = function_exists( 'mb_strtolower' ) ? mb_strtolower( $value, 'UTF-8' ) : strtolower( $value );
		if ( '' === $value ) {
			return null;
		}

		$had_scheme = (bool) preg_match( '#^https?://#', $value );
		$value      = (string) preg_replace( '#^https?://#', '', $value );
		if ( $had_scheme ) {
			$slash     = strpos( $value, '/' );
			$authority = false === $slash ? $value : substr( $value, 0, $slash );
			$at        = strrpos( $authority, '@' );
			if ( false !== $at ) {
				$value = substr( $authority, $at + 1 ) . ( false === $slash ? '' : substr( $value, $slash ) );
			}
		}

		$parts = preg_split( '#[/?\#]#', $value );
		$value = is_array( $parts ) ? (string) $parts[0] : '';
		if ( '' === $value || '[' === $value[0] ) {
			return null;
		}
		$value = (string) preg_replace( '/\.$/D', '', $value );

		if ( preg_match( '/^(.*):(\d+)$/D', $value, $port ) && '' !== $port[1] ) {
			$value = $port[1];
		}
		if ( false !== strpos( $value, ':' ) ) {
			return null;
		}
		if ( 0 === strpos( $value, 'www.' ) && false !== strpos( $value, '.', 4 ) ) {
			$value = substr( $value, 4 );
		}
		$value = (string) preg_replace( '/\.$/D', '', $value );
		if ( '' === $value || self::is_ip_literal( $value ) ) {
			return null;
		}

		$ascii = self::to_ascii( $value );
		if ( null === $ascii ) {
			return null;
		}
		$ascii = (string) preg_replace( '/\.$/D', '', strtolower( $ascii ) );
		return self::is_valid_domain( $ascii ) ? $ascii : null;
	}

	/**
	 * Convert an internationalized host name to ASCII punycode.
	 *
	 * @param string $host Host name.
	 * @return string|null
	 */
	private static function to_ascii( $host ) {
		if ( ! preg_match( '/[^\x00-\x7F]/', $host ) ) {
			return $host;
		}
		if ( ! function_exists( 'idn_to_ascii' ) || ! defined( 'INTL_IDNA_VARIANT_UTS46' ) ) {
			return null;
		}
		$ascii = idn_to_ascii( $host, IDNA_NONTRANSITIONAL_TO_ASCII, INTL_IDNA_VARIANT_UTS46 );
		return ( false === $ascii || '' === $ascii ) ? null : $ascii;
	}

	/**
	 * Whether a lowercase ASCII string is a public domain name we can check.
	 *
	 * @param string $domain Domain.
	 * @return bool
	 */
	public static function is_valid_domain( $domain ) {
		$label = '(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)';
		$tld   = '(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)';
		return (bool) preg_match( '/^(?=.{1,253}$)(?:' . $label . '\.)+' . $tld . '$/D', $domain )
			&& ! self::is_ip_literal( $domain )
			&& ! self::is_reserved_host( $domain );
	}

	/**
	 * Whether a host is an IP literal.
	 *
	 * @param string $host Host.
	 * @return bool
	 */
	public static function is_ip_literal( $host ) {
		if ( 0 === strpos( $host, '[' ) || false !== strpos( $host, ':' ) ) {
			return true;
		}
		return (bool) preg_match( '/^(?:\d{1,3}\.){3}\d{1,3}$/D', $host );
	}

	/**
	 * Whether a host uses localhost or a reserved TLD.
	 *
	 * @param string $host Host.
	 * @return bool
	 */
	public static function is_reserved_host( $host ) {
		if ( 'localhost' === $host || '.localhost' === substr( $host, -10 ) ) {
			return true;
		}
		$labels = explode( '.', $host );
		return in_array( end( $labels ), self::RESERVED_TLDS, true );
	}

	/**
	 * Normalize a DKIM selector (one DNS label).
	 *
	 * @param mixed $input Raw selector.
	 * @return string|null
	 */
	public static function normalize_selector( $input ) {
		if ( ! is_string( $input ) ) {
			return null;
		}
		$value = strtolower( trim( $input ) );
		if ( '' === $value || ! preg_match( '/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $value ) ) {
			return null;
		}
		return $value;
	}

	/**
	 * Parse a semicolon-separated tag list (DKIM, DMARC).
	 *
	 * @param string $record Record text.
	 * @return array<int, array{key: string, value: string}>
	 */
	public static function parse_tag_list( $record ) {
		$tags = array();
		foreach ( explode( ';', $record ) as $part ) {
			$part = trim( $part );
			if ( '' === $part ) {
				continue;
			}
			$eq = strpos( $part, '=' );
			if ( false === $eq ) {
				$tags[] = array(
					'key'   => strtolower( $part ),
					'value' => '',
				);
				continue;
			}
			$tags[] = array(
				'key'   => strtolower( trim( substr( $part, 0, $eq ) ) ),
				'value' => trim( substr( $part, $eq + 1 ) ),
			);
		}
		return $tags;
	}

	/**
	 * First value for a tag key.
	 *
	 * @param array  $tags Parsed tags.
	 * @param string $key  Key.
	 * @return string|null
	 */
	private static function tag_value( array $tags, $key ) {
		foreach ( $tags as $tag ) {
			if ( $tag['key'] === $key ) {
				return $tag['value'];
			}
		}
		return null;
	}

	/*
	 * ------------------------------------------------------------------
	 * MX.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Parse "priority host" MX data.
	 *
	 * @param string $data MX data.
	 * @return array{priority: int, host: string}|null
	 */
	public static function parse_mx_data( $data ) {
		$trimmed = trim( (string) $data );
		$null_mx = array(
			'priority' => 0,
			'host'     => '.',
		);
		if ( '0' === $trimmed || '0.' === $trimmed ) {
			return $null_mx;
		}
		if ( ! preg_match( '/^(\d+)(?:\s+(\S+))?$/D', $trimmed, $match ) ) {
			return null;
		}
		$priority = (int) $match[1];
		$raw_host = isset( $match[2] ) ? $match[2] : '';
		$host     = strtolower( (string) preg_replace( '/\.$/D', '', $raw_host ) );
		if ( 0 === $priority && ( '.' === $raw_host || '' === $raw_host || '' === $host ) ) {
			return $null_mx;
		}
		if ( '' === $host ) {
			return null;
		}
		return array(
			'priority' => $priority,
			'host'     => $host,
		);
	}

	/**
	 * Analyze MX records.
	 *
	 * @param string[] $data MX data strings.
	 * @return array
	 */
	public static function analyze_mx( array $data ) {
		$records = array();
		foreach ( $data as $item ) {
			$parsed = self::parse_mx_data( $item );
			if ( null !== $parsed ) {
				$records[] = $parsed;
			}
		}
		usort(
			$records,
			static function ( $a, $b ) {
				return ( $a['priority'] - $b['priority'] ) ? $a['priority'] - $b['priority'] : strcmp( $a['host'], $b['host'] );
			}
		);
		$hosts = array_column( $records, 'host' );

		if ( 1 === count( $records ) && '.' === $records[0]['host'] ) {
			return array(
				'status'  => 'pass',
				'title'   => __( 'Null MX (0 .)', 'authfix-email-authentication-check' ),
				'message' => __( 'This domain does not accept email. The record is published on purpose, not missing.', 'authfix-email-authentication-check' ),
				'record'  => '0 .',
				'hosts'   => array( '.' ),
			);
		}

		if ( empty( $hosts ) ) {
			return array(
				'status'  => 'fail',
				'title'   => __( 'No MX Found', 'authfix-email-authentication-check' ),
				'message' => __( 'Your domain cannot receive replies or bounces. Add an MX record from your email provider.', 'authfix-email-authentication-check' ),
				'record'  => '',
				'hosts'   => array(),
			);
		}

		$found = implode( ', ', $hosts );
		$lines = array();
		foreach ( $records as $record ) {
			$lines[] = $record['priority'] . ' ' . $record['host'];
		}

		if ( 1 === count( $hosts ) ) {
			return array(
				'status'  => 'warn',
				'title'   => __( 'Only 1 MX Found', 'authfix-email-authentication-check' ),
				/* translators: %s: mail server host name. */
				'message' => sprintf( __( 'Found: %s. Having only 1 MX record has no backup mail server.', 'authfix-email-authentication-check' ), $found ),
				'record'  => implode( "\n", $lines ),
				'hosts'   => $hosts,
			);
		}

		return array(
			'status'  => 'pass',
			'title'   => __( 'MX Found', 'authfix-email-authentication-check' ),
			/* translators: %s: comma-separated mail server host names. */
			'message' => sprintf( __( 'Your domain can receive email. Found: %s', 'authfix-email-authentication-check' ), $found ),
			'record'  => implode( "\n", $lines ),
			'hosts'   => $hosts,
		);
	}

	/*
	 * ------------------------------------------------------------------
	 * SPF.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Whether a TXT string is an SPF record.
	 *
	 * @param string $record TXT string.
	 * @return bool
	 */
	public static function is_spf_record( $record ) {
		$parts = preg_split( '/\s+/', trim( $record ), -1, PREG_SPLIT_NO_EMPTY );
		return is_array( $parts ) && ! empty( $parts ) && 'v=spf1' === strtolower( $parts[0] );
	}

	/**
	 * SPF records among TXT strings.
	 *
	 * @param string[] $records TXT strings.
	 * @return string[]
	 */
	private static function spf_records_of( array $records ) {
		$spf = array();
		foreach ( $records as $record ) {
			$record = trim( $record );
			if ( self::is_spf_record( $record ) ) {
				$spf[] = $record;
			}
		}
		return $spf;
	}

	/**
	 * Split an SPF record into directives.
	 *
	 * @param string $record SPF record.
	 * @return array|null Directives, or null when the record is not SPF.
	 */
	public static function tokenize_spf( $record ) {
		$parts = preg_split( '/\s+/', trim( $record ), -1, PREG_SPLIT_NO_EMPTY );
		if ( ! is_array( $parts ) || empty( $parts ) || 'v=spf1' !== strtolower( $parts[0] ) ) {
			return null;
		}
		$qualifiers = array( '+', '-', '~', '?' );
		$directives = array();
		foreach ( array_slice( $parts, 1 ) as $raw ) {
			$first  = substr( $raw, 0, 1 );
			$equals = strpos( $raw, '=' );
			if ( false !== $equals && ! in_array( $first, $qualifiers, true ) ) {
				$directives[] = array(
					'type'      => 'modifier',
					'name'      => strtolower( substr( $raw, 0, $equals ) ),
					'qualifier' => '+',
					'value'     => (string) substr( $raw, $equals + 1 ),
					'raw'       => $raw,
				);
				continue;
			}
			$qualifier = '+';
			$body      = $raw;
			if ( in_array( $first, $qualifiers, true ) ) {
				$qualifier = $first;
				$body      = (string) substr( $raw, 1 );
			}
			$value = null;
			$colon = strpos( $body, ':' );
			if ( false !== $colon ) {
				$name  = strtolower( substr( $body, 0, $colon ) );
				$value = (string) substr( $body, $colon + 1 );
			} else {
				$slash = strpos( $body, '/' );
				$name  = strtolower( false === $slash ? $body : substr( $body, 0, $slash ) );
			}
			$directives[] = array(
				'type'      => 'mechanism',
				'name'      => $name,
				'qualifier' => $qualifier,
				'value'     => $value,
				'raw'       => $raw,
			);
		}
		return $directives;
	}

	/**
	 * Whether a mechanism is syntactically valid (RFC 7208 section 5).
	 *
	 * @param array $directive Mechanism directive.
	 * @return bool
	 */
	private static function is_valid_mechanism( array $directive ) {
		$name = $directive['name'];
		if ( ! in_array( $name, self::KNOWN_MECHANISMS, true ) ) {
			return false;
		}
		if ( 'all' === $name ) {
			return null === $directive['value'] && strtolower( ltrim( $directive['raw'], '+-~?' ) ) === 'all';
		}
		if ( in_array( $name, array( 'ip4', 'ip6', 'exists' ), true ) ) {
			return null !== $directive['value'] && '' !== $directive['value'];
		}
		return true;
	}

	/**
	 * Domain-spec before an optional CIDR prefix. Macros cannot be resolved.
	 *
	 * @param string|null $value Mechanism value.
	 * @return string|null
	 */
	public static function spf_domain_spec( $value ) {
		if ( null === $value || '' === $value ) {
			return null;
		}
		$parts = explode( '/', $value );
		$host  = strtolower( (string) preg_replace( '/\.$/D', '', $parts[0] ) );
		if ( '' === $host || false !== strpos( $host, '%' ) ) {
			return null;
		}
		return $host;
	}

	/**
	 * Analyze the SPF record at a domain, walking includes and redirects.
	 *
	 * @param string   $domain  Domain.
	 * @param string[] $records TXT strings at the domain.
	 * @return array
	 */
	public function analyze_spf( $domain, array $records ) {
		if ( 0.0 === $this->deadline ) {
			$this->deadline = microtime( true ) + self::TIME_BUDGET;
		}
		$spf   = self::spf_records_of( $records );
		$state = array(
			'lookups'           => 0,
			'loop'              => false,
			'depth_limited'     => false,
			'fetch_limited'     => false,
			'fetches'           => 0,
			'broken_target'     => null,
			'syntax_error'      => null,
			'transient'         => false,
			'redirect_followed' => null,
			'effective_record'  => null,
			'stack'             => array(),
		);
		if ( empty( $spf ) ) {
			return self::spf_result( 'fail', 'missing', $spf, null, $state );
		}
		if ( count( $spf ) > 1 ) {
			return self::spf_result( 'fail', 'multiple', $spf, null, $state );
		}

		$all = $this->spf_walk( $domain, $spf[0], 0, $state );

		$over_limit = $state['lookups'] > self::SPF_LOOKUP_LIMIT || $state['depth_limited'] || $state['fetch_limited'];
		$issue      = 'pass';
		$status     = 'pass';
		if ( '+' === $all ) {
			$issue  = 'plusall';
			$status = 'fail';
		} elseif ( $over_limit ) {
			$issue  = 'lookups';
			$status = 'fail';
		} elseif ( $state['loop'] ) {
			$issue  = 'loop';
			$status = 'fail';
		} elseif ( null !== $state['syntax_error'] ) {
			$issue  = 'syntax';
			$status = 'fail';
		} elseif ( null !== $state['broken_target'] ) {
			$issue  = 'broken';
			$status = 'fail';
		} elseif ( $state['transient'] ) {
			$issue  = 'transient';
			$status = 'warn';
		} elseif ( '~' === $all ) {
			$issue  = 'softfail';
			$status = 'warn';
		} elseif ( '?' === $all ) {
			$issue  = 'neutral';
			$status = 'warn';
		} elseif ( null === $all ) {
			$issue  = 'noall';
			$status = 'warn';
		}
		return self::spf_result( $status, $issue, $spf, $all, $state );
	}

	/**
	 * Build an SPF analysis array.
	 *
	 * @param string      $status  pass, warn or fail.
	 * @param string      $issue   Issue code.
	 * @param string[]    $records SPF records.
	 * @param string|null $all     Qualifier on the all mechanism.
	 * @param array       $state   Walk state.
	 * @return array
	 */
	private static function spf_result( $status, $issue, array $records, $all, array $state ) {
		return array(
			'status'            => $status,
			'issue'             => $issue,
			'records'           => $records,
			'lookup_count'      => $state['lookups'],
			'all_qualifier'     => $all,
			'broken_target'     => $state['broken_target'],
			'syntax_error'      => $state['syntax_error'],
			'transient'         => $state['transient'],
			'redirect_followed' => $state['redirect_followed'],
			'effective_record'  => $state['effective_record'],
		);
	}

	/**
	 * Walk one SPF record.
	 *
	 * @param string $domain Domain that owns the record.
	 * @param string $record SPF record.
	 * @param int    $depth  Nesting depth.
	 * @param array  $state  Walk state, by reference.
	 * @return string|null Qualifier on the all mechanism.
	 */
	private function spf_walk( $domain, $record, $depth, array &$state ) {
		if ( isset( $state['stack'][ $domain ] ) ) {
			$state['loop'] = true;
			return null;
		}
		$state['stack'][ $domain ] = true;

		$directives = self::tokenize_spf( $record );
		if ( null === $directives ) {
			$state['broken_target'] = $domain;
			unset( $state['stack'][ $domain ] );
			return null;
		}

		$all            = null;
		$redirect       = null;
		$redirect_count = 0;
		$includes       = array();

		foreach ( $directives as $directive ) {
			if ( 'modifier' === $directive['type'] ) {
				if ( 'redirect' === $directive['name'] ) {
					++$redirect_count;
					if ( null === $redirect ) {
						$redirect = $directive['value'];
					}
				}
				continue;
			}
			if ( null === $state['syntax_error'] && ! self::is_valid_mechanism( $directive ) ) {
				$state['syntax_error'] = $directive['raw'];
			}
			if ( 'all' === $directive['name'] && null === $all ) {
				$all = $directive['qualifier'];
			}
			if ( ! in_array( $directive['name'], self::LOOKUP_MECHANISMS, true ) ) {
				continue;
			}
			++$state['lookups'];
			if ( 'include' === $directive['name'] ) {
				if ( null === $directive['value'] || '' === $directive['value'] ) {
					$state['broken_target'] = $domain;
				} else {
					$target = self::spf_domain_spec( $directive['value'] );
					if ( null !== $target ) {
						$includes[] = $target;
					}
				}
			}
		}

		foreach ( $includes as $target ) {
			if ( $state['lookups'] > self::SPF_LOOKUP_LIMIT ) {
				break;
			}
			if ( ! $this->within_budget() ) {
				$state['transient'] = true;
				break;
			}
			$this->spf_recurse( $target, $depth, $state );
		}

		if ( null === $all && $redirect_count > 0 ) {
			$state['lookups'] += $redirect_count;
			if ( $redirect_count > 1 ) {
				$state['broken_target'] = $domain;
			} else {
				$target = self::spf_domain_spec( $redirect );
				if ( null === $target ) {
					$state['broken_target'] = $domain;
				} elseif ( ! $this->within_budget() ) {
					$state['transient'] = true;
				} else {
					if ( 0 === $depth ) {
						$state['redirect_followed'] = $target;
					}
					$child = $this->spf_recurse( $target, $depth, $state );
					if ( 0 === $depth && null !== $child['record'] ) {
						$state['effective_record'] = $child['record'];
					}
					$all = $child['all'];
				}
			}
		}

		unset( $state['stack'][ $domain ] );
		return $all;
	}

	/**
	 * Fetch and walk a nested SPF target.
	 *
	 * @param string $target Target domain.
	 * @param int    $depth  Parent depth.
	 * @param array  $state  Walk state, by reference.
	 * @return array{all: string|null, record: string|null}
	 */
	private function spf_recurse( $target, $depth, array &$state ) {
		$none = array(
			'all'    => null,
			'record' => null,
		);
		if ( isset( $state['stack'][ $target ] ) ) {
			$state['loop'] = true;
			return $none;
		}
		if ( $depth + 1 > self::SPF_MAX_DEPTH ) {
			$state['depth_limited'] = true;
			return $none;
		}
		if ( $state['fetches'] >= self::SPF_MAX_NESTED_FETCHES ) {
			$state['fetch_limited'] = true;
			return $none;
		}
		++$state['fetches'];

		$records = $this->resolver->txt( $target );
		if ( false === $records ) {
			if ( ! $this->within_budget() ) {
				$state['transient'] = true;
				return $none;
			}
			$records = $this->resolver->txt( $target );
			if ( false === $records ) {
				$state['transient'] = true;
				return $none;
			}
		}

		$spf = self::spf_records_of( $records );
		if ( 1 !== count( $spf ) || '' === $spf[0] ) {
			$state['broken_target'] = $target;
			return $none;
		}
		$all = $this->spf_walk( $target, $spf[0], $depth + 1, $state );
		return array(
			'all'    => $all,
			'record' => $spf[0],
		);
	}

	/**
	 * True for "v=spf1 -all" (optional exp=). Any sender mechanism returns false.
	 *
	 * @param string $record SPF record (first line used).
	 * @return bool
	 */
	public static function spf_declares_no_senders( $record ) {
		$lines      = explode( "\n", (string) $record );
		$directives = self::tokenize_spf( $lines[0] );
		if ( null === $directives ) {
			return false;
		}
		$saw_fail_all = false;
		foreach ( $directives as $directive ) {
			if ( 'modifier' === $directive['type'] ) {
				if ( 'redirect' === $directive['name'] ) {
					return false;
				}
				continue;
			}
			if ( 'all' === $directive['name'] && '-' === $directive['qualifier'] ) {
				$saw_fail_all = true;
				continue;
			}
			return false;
		}
		return $saw_fail_all;
	}

	/**
	 * Turn an SPF analysis into a display card.
	 *
	 * @param array $analysis SPF analysis.
	 * @return array
	 */
	public static function spf_check_from_analysis( array $analysis ) {
		$lines = $analysis['records'];
		if ( $analysis['redirect_followed'] && $analysis['effective_record'] ) {
			$lines[] = 'redirect ' . $analysis['redirect_followed'] . ': ' . $analysis['effective_record'];
		}
		$text = self::spf_text( $analysis );
		return array(
			'status'       => $analysis['status'],
			'title'        => $text[0],
			'message'      => $text[1],
			'record'       => implode( "\n", $lines ),
			'lookup_count' => $analysis['lookup_count'],
			'record_count' => count( $analysis['records'] ),
			'issue'        => $analysis['issue'],
		);
	}

	/**
	 * Title and plain-English explanation for an SPF result.
	 *
	 * @param array $analysis SPF analysis.
	 * @return string[] Title and message.
	 */
	private static function spf_text( array $analysis ) {
		$limit = self::SPF_LOOKUP_LIMIT;
		switch ( $analysis['issue'] ) {
			case 'missing':
				return array( __( 'No SPF Found', 'authfix-email-authentication-check' ), __( 'Anyone can pretend to send as you. Spammers love this. You need an SPF record.', 'authfix-email-authentication-check' ) );
			case 'multiple':
				return array(
					__( 'Multiple SPF Records', 'authfix-email-authentication-check' ),
					/* translators: %d: number of SPF records. */
					sprintf( __( 'You have %d SPF records. Only 1 is allowed. Merge them into one.', 'authfix-email-authentication-check' ), count( $analysis['records'] ) ),
				);
			case 'plusall':
				$extra = '';
				if ( $analysis['lookup_count'] > $limit ) {
					/* translators: 1: number of DNS lookups, 2: lookup limit. */
					$extra = ' ' . sprintf( __( 'You also have %1$d lookups. Limit is %2$d.', 'authfix-email-authentication-check' ), $analysis['lookup_count'], $limit );
				}
				return array( __( 'SPF Uses +all', 'authfix-email-authentication-check' ), __( '+all lets anyone send as the domain.', 'authfix-email-authentication-check' ) . $extra );
			case 'lookups':
				return array(
					__( 'SPF Has Too Many Lookups', 'authfix-email-authentication-check' ),
					/* translators: 1: number of DNS lookups, 2: lookup limit. */
					sprintf( __( 'You have %1$d lookups. Limit is %2$d. Your SPF will fail randomly. Remove unused includes.', 'authfix-email-authentication-check' ), $analysis['lookup_count'], $limit ),
				);
			case 'loop':
				return array( __( 'SPF Record Has a Loop', 'authfix-email-authentication-check' ), __( 'An include or redirect refers back to a domain already being checked. Receivers will reject this SPF. Remove the cycle.', 'authfix-email-authentication-check' ) );
			case 'syntax':
				return array(
					__( 'SPF Record Has a Syntax Error', 'authfix-email-authentication-check' ),
					/* translators: %s: the SPF term that is not valid. */
					sprintf( __( 'The term "%s" is not a valid SPF mechanism. Receivers treat that as a permanent error. Fix or remove it.', 'authfix-email-authentication-check' ), (string) $analysis['syntax_error'] ),
				);
			case 'transient':
				return array( __( 'SPF Check Incomplete', 'authfix-email-authentication-check' ), __( 'A DNS lookup timed out while following an include or redirect. Use Re-check to try again.', 'authfix-email-authentication-check' ) );
			case 'broken':
				$target = $analysis['broken_target'] ? ' (' . $analysis['broken_target'] . ')' : '';
				return array(
					__( 'SPF Include Is Broken', 'authfix-email-authentication-check' ),
					/* translators: %s: the include or redirect target in parentheses, or empty. */
					sprintf( __( 'An include or redirect%s has no usable SPF record. Receivers treat that as a permanent error.', 'authfix-email-authentication-check' ), $target ),
				);
			case 'softfail':
				return array( __( 'SPF Found, But Soft', 'authfix-email-authentication-check' ), __( 'You use ~all (soft fail). Change to -all (hard fail) once you confirm all senders are listed. Otherwise spammers can still spoof you.', 'authfix-email-authentication-check' ) );
			case 'neutral':
				return array( __( 'SPF Found, But Neutral', 'authfix-email-authentication-check' ), __( 'You use ?all. Receivers are not told to reject unmatched mail. Change to -all once every sender is listed.', 'authfix-email-authentication-check' ) );
			case 'noall':
				return array( __( 'SPF Found, But No all Mechanism', 'authfix-email-authentication-check' ), __( 'Add -all at the end once every sender is listed. Without it, receivers are not told to reject unmatched mail.', 'authfix-email-authentication-check' ) );
		}
		$record = $analysis['effective_record'] ? $analysis['effective_record'] : ( isset( $analysis['records'][0] ) ? $analysis['records'][0] : 'v=spf1 -all' );
		if ( self::spf_declares_no_senders( $record ) ) {
			return array( __( 'SPF Found', 'authfix-email-authentication-check' ), __( 'This record authorizes no senders. Receivers are told to reject mail that claims to come from this domain.', 'authfix-email-authentication-check' ) );
		}
		return array( __( 'SPF Found', 'authfix-email-authentication-check' ), __( 'You have authorized senders. Good.', 'authfix-email-authentication-check' ) );
	}

	/*
	 * ------------------------------------------------------------------
	 * DKIM.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Parse a DKIM key record (RFC 6376 section 3.6.1).
	 *
	 * @param string $record TXT record.
	 * @return array{valid: bool, revoked: bool}
	 */
	public static function parse_dkim_record( $record ) {
		$tags       = self::parse_tag_list( $record );
		$version    = self::tag_value( $tags, 'v' );
		$public_key = self::tag_value( $tags, 'p' );
		$version_ok = null === $version || 'DKIM1' === strtoupper( $version );

		$key = 'missing';
		if ( null !== $public_key ) {
			$compact = (string) preg_replace( '/\s+/', '', $public_key );
			if ( strlen( $compact ) >= 2 && '"' === $compact[0] && '"' === substr( $compact, -1 ) ) {
				$compact = (string) preg_replace( '/\s+/', '', substr( $compact, 1, -1 ) );
			}
			if ( '' === $compact ) {
				$key = 'revoked';
			} else {
				$key = self::is_dkim_base64( $compact ) ? 'present' : 'invalid';
			}
		}
		return array(
			'valid'   => $version_ok && 'present' === $key,
			'revoked' => 'revoked' === $key,
		);
	}

	/**
	 * Standard base64 check (RFC 4648 section 4), padding optional.
	 *
	 * @param string $value Compact key.
	 * @return bool
	 */
	private static function is_dkim_base64( $value ) {
		if ( ! preg_match( '#^[A-Za-z0-9+/]+={0,2}$#D', $value ) ) {
			return false;
		}
		$padding = '==' === substr( $value, -2 ) ? 2 : ( '=' === substr( $value, -1 ) ? 1 : 0 );
		if ( $padding > 0 && 0 !== strlen( $value ) % 4 ) {
			return false;
		}
		$body = strlen( $value ) - $padding;
		return $body > 0 && 1 !== $body % 4;
	}

	/**
	 * Format per-selector lines; summarize wildcard answers and long lists.
	 *
	 * @param array $entries Each with selector and record.
	 * @return string
	 */
	private static function format_dkim_lines( array $entries ) {
		if ( empty( $entries ) ) {
			return '';
		}
		$records = array();
		$lines   = array();
		foreach ( $entries as $entry ) {
			$records[ $entry['record'] ] = true;
			$lines[]                     = $entry['selector'] . ': ' . $entry['record'];
		}
		if ( 1 === count( $records ) && count( $entries ) >= 3 ) {
			/* translators: 1: number of selectors, 2: the TXT record. */
			return sprintf( __( 'Same TXT on %1$d selectors (wildcard _domainkey): %2$s', 'authfix-email-authentication-check' ), count( $entries ), $entries[0]['record'] );
		}
		if ( count( $entries ) > 6 ) {
			$rest = count( $entries ) - 3;
			/* translators: %d: number of additional selectors. */
			return implode( "\n", array_slice( $lines, 0, 3 ) ) . "\n" . sprintf( _n( '%d more selector', '%d more selectors', $rest, 'authfix-email-authentication-check' ), $rest );
		}
		return implode( "\n", $lines );
	}

	/**
	 * Analyze DKIM selector probes.
	 *
	 * @param array       $probes          Each with selector and records.
	 * @param string|null $custom_selector Custom selector, if any.
	 * @return array
	 */
	public static function analyze_dkim( array $probes, $custom_selector ) {
		$valid   = array();
		$invalid = array();
		$passing = array();
		$failing = array();
		$checked = array();

		foreach ( $probes as $probe ) {
			$checked[] = $probe['selector'];
			if ( empty( $probe['records'] ) ) {
				continue;
			}
			$good = array();
			foreach ( $probe['records'] as $record ) {
				$parsed = self::parse_dkim_record( $record );
				if ( $parsed['valid'] ) {
					$good[] = $record;
				}
			}
			if ( ! empty( $good ) ) {
				$valid[] = $probe['selector'];
				foreach ( $good as $record ) {
					$passing[] = array(
						'selector' => $probe['selector'],
						'record'   => $record,
					);
				}
			} else {
				$invalid[] = $probe['selector'];
				$failing[] = array(
					'selector' => $probe['selector'],
					'record'   => implode( ' | ', $probe['records'] ),
				);
			}
		}

		$base = array(
			'selectors_checked' => $checked,
			'valid_selectors'   => $valid,
			'invalid_selectors' => $invalid,
			'custom_selector'   => $custom_selector,
		);

		if ( ! empty( $valid ) ) {
			return array_merge(
				$base,
				array(
					'status'  => 'pass',
					'title'   => __( 'DKIM Found', 'authfix-email-authentication-check' ),
					/* translators: %s: DKIM selector. */
					'message' => sprintf( __( 'Found on selector %s. Your emails are cryptographically signed.', 'authfix-email-authentication-check' ), $valid[0] ),
					'record'  => self::format_dkim_lines( $passing ),
				)
			);
		}

		if ( ! empty( $invalid ) ) {
			$distinct = array();
			foreach ( $failing as $entry ) {
				$distinct[ $entry['record'] ] = true;
			}
			$wildcard = count( $failing ) >= 3 && 1 === count( $distinct );
			return array_merge(
				$base,
				array(
					'status'  => 'fail',
					'title'   => __( 'DKIM Record Invalid', 'authfix-email-authentication-check' ),
					'message' => $wildcard
						/* translators: %d: number of selectors. */
						? sprintf( __( 'The same malformed TXT answered on %d selectors (wildcard _domainkey). Regenerate the real key in your provider.', 'authfix-email-authentication-check' ), count( $invalid ) )
						/* translators: %s: DKIM selector. */
						: sprintf( __( 'Found a record at %s but it is malformed. Regenerate it in your provider.', 'authfix-email-authentication-check' ), $invalid[0] ),
					'record'  => self::format_dkim_lines( $failing ),
				)
			);
		}

		/* translators: %s: comma-separated list of DKIM selectors. */
		$message = sprintf( __( 'We checked %s. If you use a custom selector, add it manually. Without DKIM, that is one less check Gmail and Yahoo can make.', 'authfix-email-authentication-check' ), implode( ', ', self::COMMON_DKIM_SELECTORS ) );
		if ( $custom_selector && ! in_array( $custom_selector, self::COMMON_DKIM_SELECTORS, true ) ) {
			/* translators: %s: custom DKIM selector. */
			$message .= ' ' . sprintf( __( 'Also checked custom selector %s. A selector that does not answer cannot prove DKIM is missing.', 'authfix-email-authentication-check' ), $custom_selector );
		}
		return array_merge(
			$base,
			array(
				'status'  => 'warn',
				'title'   => __( 'No DKIM Found on Common Selectors', 'authfix-email-authentication-check' ),
				'message' => $message,
				'record'  => '',
			)
		);
	}

	/*
	 * ------------------------------------------------------------------
	 * DMARC.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Analyze TXT records at _dmarc.<domain>.
	 *
	 * @param string[] $records TXT strings.
	 * @return array
	 */
	public static function analyze_dmarc( array $records ) {
		$dmarc = array();
		foreach ( $records as $record ) {
			$record = trim( $record );
			$tags   = self::parse_tag_list( $record );
			if ( isset( $tags[0] ) && 'v' === $tags[0]['key'] && 'DMARC1' === strtoupper( $tags[0]['value'] ) ) {
				$dmarc[] = $record;
			}
		}

		if ( empty( $dmarc ) ) {
			return self::dmarc_failed( empty( $records ) ? 'missing' : 'malformed', $records );
		}
		if ( count( $dmarc ) > 1 ) {
			return self::dmarc_failed( 'multiple', $dmarc );
		}

		$tags     = self::parse_tag_list( $dmarc[0] );
		$policies = array( 'none', 'quarantine', 'reject' );
		$policy   = strtolower( (string) self::tag_value( $tags, 'p' ) );
		if ( ! in_array( $policy, $policies, true ) ) {
			return self::dmarc_failed( 'malformed', $dmarc );
		}

		$pct     = null;
		$pct_raw = self::tag_value( $tags, 'pct' );
		if ( null !== $pct_raw ) {
			if ( ! preg_match( '/^\d{1,3}$/D', $pct_raw ) || (int) $pct_raw > 100 ) {
				return self::dmarc_failed( 'malformed', $dmarc );
			}
			$pct = (int) $pct_raw;
		}

		$sp     = null;
		$sp_raw = strtolower( (string) self::tag_value( $tags, 'sp' ) );
		if ( '' !== $sp_raw ) {
			if ( ! in_array( $sp_raw, $policies, true ) ) {
				return self::dmarc_failed( 'malformed', $dmarc );
			}
			$sp = $sp_raw;
		}

		$rua     = trim( (string) self::tag_value( $tags, 'rua' ) );
		$rua     = '' === $rua ? null : $rua;
		$has_rua = ! empty( self::parse_dmarc_mailto_list( $rua ) );

		$issue  = $policy;
		$status = 'pass';
		if ( 'none' === $policy ) {
			$status = 'warn';
		} elseif ( ! $has_rua ) {
			$issue  = 'no-rua';
			$status = 'warn';
		} elseif ( null !== $pct && $pct < 100 ) {
			$issue  = 'partial';
			$status = 'warn';
		}

		return array(
			'status'  => $status,
			'issue'   => $issue,
			'records' => $dmarc,
			'policy'  => $policy,
			'sp'      => $sp,
			'pct'     => $pct,
			'rua'     => $rua,
			'has_rua' => $has_rua,
		);
	}

	/**
	 * Failed DMARC analysis.
	 *
	 * @param string   $issue   missing, multiple or malformed.
	 * @param string[] $records Records found.
	 * @return array
	 */
	private static function dmarc_failed( $issue, array $records ) {
		return array(
			'status'  => 'fail',
			'issue'   => $issue,
			'records' => $records,
			'policy'  => null,
			'sp'      => null,
			'pct'     => null,
			'rua'     => null,
			'has_rua' => false,
		);
	}

	/**
	 * Mailboxes from a rua= or ruf= list (RFC 7489 section 6.2). Invalid URIs are dropped.
	 *
	 * @param string|null $value Tag value.
	 * @return string[]
	 */
	public static function parse_dmarc_mailto_list( $value ) {
		if ( null === $value || '' === $value ) {
			return array();
		}
		$found = array();
		foreach ( explode( ',', $value ) as $part ) {
			$uri = trim( $part );
			if ( '' === $uri ) {
				continue;
			}
			$bang = strrpos( $uri, '!' );
			if ( false !== $bang ) {
				if ( ! preg_match( '/^!(\d+)([kmgt])?$/iD', substr( $uri, $bang ) ) ) {
					continue;
				}
				$uri = substr( $uri, 0, $bang );
			}
			if ( 0 !== stripos( $uri, 'mailto:' ) ) {
				continue;
			}
			$email = substr( $uri, 7 );
			if ( self::is_strict_mailbox( $email ) ) {
				$found[] = $email;
			}
		}
		return $found;
	}

	/**
	 * One strict mailbox address.
	 *
	 * @param string $email Address.
	 * @return bool
	 */
	public static function is_strict_mailbox( $email ) {
		if ( ! is_string( $email ) || '' === $email || strlen( $email ) > 254 || trim( $email ) !== $email ) {
			return false;
		}
		if ( preg_match( '/[\s;,<>"\'\\\\]|[\x00-\x1f]/', $email ) ) {
			return false;
		}
		$at = strpos( $email, '@' );
		if ( false === $at || 0 === $at || false !== strpos( $email, '@', $at + 1 ) ) {
			return false;
		}
		$local = substr( $email, 0, $at );
		$host  = substr( $email, $at + 1 );
		if ( ! preg_match( '/^[A-Za-z0-9._%+-]+$/D', $local ) || '.' === $local[0] || '.' === substr( $local, -1 ) || false !== strpos( $local, '..' ) ) {
			return false;
		}
		$ascii = self::to_ascii( (string) preg_replace( '/\.$/D', '', strtolower( $host ) ) );
		if ( null === $ascii ) {
			return false;
		}
		$ascii = strtolower( $ascii );
		return self::is_valid_domain( $ascii ) || (bool) preg_match( '/^xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?$/D', $ascii );
	}

	/**
	 * Turn a DMARC analysis into a display card.
	 *
	 * @param array  $analysis DMARC analysis.
	 * @param string $domain   Domain.
	 * @return array
	 */
	public static function dmarc_check( array $analysis, $domain ) {
		switch ( $analysis['issue'] ) {
			case 'missing':
				$title   = __( 'No DMARC Found', 'authfix-email-authentication-check' );
				$message = __( 'Gmail and Yahoo require DMARC for bulk senders, and a missing record can hurt delivery for any domain. You need a DMARC record. Start at p=none.', 'authfix-email-authentication-check' );
				break;
			case 'multiple':
				$title = __( 'Multiple DMARC Records', 'authfix-email-authentication-check' );
				/* translators: %d: number of DMARC records. */
				$message = sprintf( __( 'You have %d DMARC records at _dmarc. Receivers ignore DMARC when there is more than one. Keep exactly one.', 'authfix-email-authentication-check' ), count( $analysis['records'] ) );
				break;
			case 'malformed':
				$title   = __( 'DMARC Record Invalid', 'authfix-email-authentication-check' );
				$message = __( 'A TXT record at _dmarc was found but it is malformed. It must start with v=DMARC1 and include p=none, p=quarantine, or p=reject.', 'authfix-email-authentication-check' );
				break;
			case 'none':
				$title   = __( 'DMARC: p=none', 'authfix-email-authentication-check' );
				$message = __( 'You are only monitoring. Fakes still get delivered. Move to p=quarantine after 14 days of clean reports.', 'authfix-email-authentication-check' );
				break;
			case 'partial':
				$title = __( 'DMARC Applies to Part of Your Mail', 'authfix-email-authentication-check' );
				/* translators: %d: DMARC pct value. */
				$message = sprintf( __( 'DMARC only applies to %d%% of mail. Raise pct=100 for full protection.', 'authfix-email-authentication-check' ), (int) $analysis['pct'] );
				break;
			case 'no-rua':
				$title = __( 'DMARC Found, But No Reporting', 'authfix-email-authentication-check' );
				/* translators: %s: domain. */
				$message = sprintf( __( 'Add rua=mailto:dmarc@%s so you get reports when someone tries to spoof you.', 'authfix-email-authentication-check' ), $domain );
				break;
			case 'quarantine':
				$title   = __( 'DMARC: p=quarantine', 'authfix-email-authentication-check' );
				$message = __( 'Good. Fakes go to spam. Consider moving to p=reject after 14 days with no issues.', 'authfix-email-authentication-check' );
				break;
			default:
				$title = __( 'DMARC: p=reject', 'authfix-email-authentication-check' );
				/* translators: %s: DMARC rua value. */
				$message = sprintf( __( 'Strongest protection. You told receivers to reject fakes. Plus you have reporting: rua=%s', 'authfix-email-authentication-check' ), (string) $analysis['rua'] );
		}
		return array(
			'status'  => $analysis['status'],
			'title'   => $title,
			'message' => $message,
			'record'  => 'missing' === $analysis['issue'] ? '' : implode( "\n", $analysis['records'] ),
			'issue'   => 'multiple' === $analysis['issue'] ? 'malformed' : $analysis['issue'],
			'policy'  => $analysis['policy'],
			'sp'      => $analysis['sp'],
			'pct'     => $analysis['pct'],
			'rua'     => $analysis['rua'],
			'has_rua' => $analysis['has_rua'],
		);
	}

	/*
	 * ------------------------------------------------------------------
	 * Non-sending domains and scoring.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Null MX + SPF "-all" with no senders + DMARC p=reject at 100%.
	 *
	 * @param array $mx         MX card.
	 * @param array $spf        SPF card.
	 * @param array $dmarc      DMARC card.
	 * @param bool  $incomplete Whether a lookup timed out.
	 * @param bool  $not_found  Whether the domain has no DNS records.
	 * @return bool
	 */
	public static function is_protected_non_sender( array $mx, array $spf, array $dmarc, $incomplete, $not_found ) {
		if ( $incomplete || $not_found ) {
			return false;
		}
		if ( array( '.' ) !== $mx['hosts'] ) {
			return false;
		}
		if ( 'pass' !== $spf['status'] || 'pass' !== $spf['issue'] || ! self::spf_declares_no_senders( $spf['record'] ) ) {
			return false;
		}
		if ( 'reject' !== $dmarc['policy'] ) {
			return false;
		}
		return null === $dmarc['pct'] || $dmarc['pct'] >= 100;
	}

	/**
	 * Score band for a numeric score.
	 *
	 * @param int $score Score 0-100.
	 * @return string green, yellow or red.
	 */
	public static function band_for_score( $score ) {
		if ( $score >= 85 ) {
			return 'green';
		}
		if ( $score >= 60 ) {
			return 'yellow';
		}
		return 'red';
	}

	/**
	 * Start at 100. DMARC missing/invalid -40, p=none -10, no rua -5; SPF broken
	 * -30 or soft fail -10 (worst single SPF penalty only); DKIM missing -20.
	 * MX is reported on its own card and does not change the score.
	 *
	 * @param array $input Keys: spf_issue, dkim_status, dmarc_status, dmarc_issue, dmarc_rua, dmarc_exists.
	 * @return array{score: int, band: string, penalties: array}
	 */
	public static function score( array $input ) {
		$score     = 100;
		$penalties = array();
		$deduct    = static function ( $code, $points ) use ( &$score, &$penalties ) {
			$penalties[] = array(
				'code'   => $code,
				'points' => $points,
			);
			$score      -= $points;
		};

		if ( 'fail' === $input['dmarc_status'] ) {
			$deduct( 'malformed' === $input['dmarc_issue'] ? 'dmarc-invalid' : 'dmarc-missing', 40 );
		} else {
			if ( 'none' === $input['dmarc_issue'] ) {
				$deduct( 'dmarc-none', 10 );
			}
			if ( $input['dmarc_exists'] && ! $input['dmarc_rua'] ) {
				$deduct( 'dmarc-rua', 5 );
			}
		}

		if ( in_array( $input['spf_issue'], self::SPF_BROKEN_ISSUES, true ) ) {
			$deduct( 'spf-broken', 30 );
		} elseif ( 'softfail' === $input['spf_issue'] ) {
			$deduct( 'spf-softfail', 10 );
		}

		if ( 'fail' === $input['dkim_status'] || 'warn' === $input['dkim_status'] ) {
			$deduct( 'dkim-missing', 20 );
		}

		$score = max( 0, min( 100, $score ) );
		return array(
			'score'     => $score,
			'band'      => self::band_for_score( $score ),
			'penalties' => $penalties,
		);
	}
}

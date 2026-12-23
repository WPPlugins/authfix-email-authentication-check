<?php
/**
 * Admin screen under Tools > Email Authentication.
 *
 * @package AuthFix_Email_Authentication_Check
 */

defined( 'ABSPATH' ) || exit;

/**
 * Registers and renders the plugin's single admin page.
 */
class AuthFix_Admin {

	/**
	 * Admin page slug.
	 */
	const PAGE_SLUG = 'authfix-email-authentication-check';

	/**
	 * Option that stores the last check result.
	 */
	const OPTION = 'authfix_eac_last_result';

	/**
	 * Nonce action.
	 */
	const NONCE_ACTION = 'authfix_eac_check';

	/**
	 * Nonce field name.
	 */
	const NONCE_FIELD = 'authfix_eac_nonce';

	/**
	 * Checker.
	 *
	 * @var AuthFix_Checker
	 */
	private $checker;

	/**
	 * Page hook suffix.
	 *
	 * @var string
	 */
	private $hook = '';

	/**
	 * Error from the current request, if any.
	 *
	 * @var string
	 */
	private $error = '';

	/**
	 * Values submitted in the current request (kept on error).
	 *
	 * @var array
	 */
	private $submitted = array();

	/**
	 * Constructor.
	 *
	 * @param AuthFix_Checker $checker Checker.
	 */
	public function __construct( AuthFix_Checker $checker ) {
		$this->checker = $checker;
	}

	/**
	 * Hook into WordPress.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'admin_menu', array( $this, 'add_page' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue' ) );
	}

	/**
	 * Add Tools > Email Authentication.
	 *
	 * @return void
	 */
	public function add_page() {
		$hook = add_management_page(
			__( 'AuthFix: Email Authentication Check', 'authfix-email-authentication-check' ),
			__( 'Email Authentication', 'authfix-email-authentication-check' ),
			'manage_options',
			self::PAGE_SLUG,
			array( $this, 'render_page' )
		);
		if ( $hook ) {
			$this->hook = $hook;
			add_action( 'load-' . $hook, array( $this, 'handle_post' ) );
		}
	}

	/**
	 * Load the stylesheet on this page only.
	 *
	 * @param string $hook_suffix Current admin page.
	 * @return void
	 */
	public function enqueue( $hook_suffix ) {
		if ( '' === $this->hook || $hook_suffix !== $this->hook ) {
			return;
		}
		wp_enqueue_style( 'authfix-eac-admin', plugins_url( 'assets/admin.css', AUTHFIX_EAC_FILE ), array(), AUTHFIX_EAC_VERSION );
	}

	/**
	 * Handle the Check and Re-check forms.
	 *
	 * @return void
	 */
	public function handle_post() {
		if ( ! isset( $_POST['authfix_eac_submit'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Presence check only; the nonce is verified below before any input is used.
			return;
		}
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to run this check.', 'authfix-email-authentication-check' ), 403 );
		}
		check_admin_referer( self::NONCE_ACTION, self::NONCE_FIELD );

		$domain   = isset( $_POST['authfix_eac_domain'] ) ? sanitize_text_field( wp_unslash( $_POST['authfix_eac_domain'] ) ) : '';
		$selector = isset( $_POST['authfix_eac_selector'] ) ? sanitize_text_field( wp_unslash( $_POST['authfix_eac_selector'] ) ) : '';

		$outcome = $this->checker->check( $domain, $selector );
		if ( ! empty( $outcome['ok'] ) ) {
			update_option( self::OPTION, $outcome['result'], false );
			wp_safe_redirect( admin_url( 'tools.php?page=' . self::PAGE_SLUG ) );
			exit;
		}

		$this->error     = (string) $outcome['error'];
		$this->submitted = array(
			'domain'   => $domain,
			'selector' => $selector,
		);
	}

	/**
	 * Host of home_url(), the default domain to check.
	 *
	 * @return string
	 */
	private function site_domain() {
		$host = wp_parse_url( home_url(), PHP_URL_HOST );
		if ( ! is_string( $host ) ) {
			return '';
		}
		$normalized = AuthFix_Checker::normalize_domain( $host );
		return null === $normalized ? $host : $normalized;
	}

	/**
	 * Saved result, if valid.
	 *
	 * @return array|null
	 */
	private function saved_result() {
		$result = get_option( self::OPTION );
		if ( ! is_array( $result ) || empty( $result['domain'] ) || ! isset( $result['score'], $result['mx'], $result['spf'], $result['dkim'], $result['dmarc'] ) ) {
			return null;
		}
		return $result;
	}

	/**
	 * Render the page.
	 *
	 * @return void
	 */
	public function render_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$result = $this->saved_result();
		if ( ! empty( $this->submitted ) ) {
			$domain   = $this->submitted['domain'];
			$selector = $this->submitted['selector'];
		} else {
			$domain   = $this->site_domain();
			$selector = ( $result && ! empty( $result['selector'] ) && $result['domain'] === $domain ) ? (string) $result['selector'] : '';
		}
		?>
		<div class="wrap authfix-eac">
			<h1><?php echo esc_html( get_admin_page_title() ); ?></h1>
			<p class="authfix-eac-intro"><?php esc_html_e( 'Check the MX, SPF, DKIM, and DMARC records for a domain you manage. Lookups run on this server using PHP DNS functions. The plugin makes no HTTP requests to AuthFix or other web services.', 'authfix-email-authentication-check' ); ?></p>

			<?php if ( ! $this->checker->dns_available() ) : ?>
				<div class="notice notice-warning inline authfix-eac-fallback">
					<p>
						<strong><?php esc_html_e( 'DNS lookups are not available on this server.', 'authfix-email-authentication-check' ); ?></strong>
						<?php esc_html_e( 'Your host has disabled the PHP dns_get_record() function, so this plugin cannot read DNS records here. Ask your host to enable it, or run the free check in your browser instead:', 'authfix-email-authentication-check' ); ?>
						<a href="<?php echo esc_url( 'https://authfix.app' ); ?>" target="_blank" rel="noopener noreferrer">authfix.app</a>
					</p>
				</div>
			<?php endif; ?>

			<?php if ( '' !== $this->error ) : ?>
				<div class="notice notice-error inline"><p><?php echo esc_html( $this->error ); ?></p></div>
			<?php endif; ?>

			<div class="authfix-eac-card authfix-eac-form-card">
				<form method="post" action="<?php echo esc_url( admin_url( 'tools.php?page=' . self::PAGE_SLUG ) ); ?>">
					<?php wp_nonce_field( self::NONCE_ACTION, self::NONCE_FIELD ); ?>
					<div class="authfix-eac-fields">
						<p class="authfix-eac-field">
							<label for="authfix-eac-domain"><?php esc_html_e( 'Domain', 'authfix-email-authentication-check' ); ?></label>
							<input type="text" id="authfix-eac-domain" name="authfix_eac_domain" class="regular-text" value="<?php echo esc_attr( $domain ); ?>" placeholder="<?php esc_attr_e( 'yourstore.com', 'authfix-email-authentication-check' ); ?>" required />
						</p>
						<p class="authfix-eac-field">
							<label for="authfix-eac-selector"><?php esc_html_e( 'Custom DKIM selector (optional)', 'authfix-email-authentication-check' ); ?></label>
							<input type="text" id="authfix-eac-selector" name="authfix_eac_selector" class="regular-text" value="<?php echo esc_attr( $selector ); ?>" placeholder="<?php esc_attr_e( 'e.g. mailjet', 'authfix-email-authentication-check' ); ?>" />
						</p>
						<p class="authfix-eac-field authfix-eac-submit">
							<button type="submit" name="authfix_eac_submit" value="check" class="button button-primary" <?php disabled( ! $this->checker->dns_available() ); ?>><?php esc_html_e( 'Check domain', 'authfix-email-authentication-check' ); ?></button>
						</p>
					</div>
					<p class="description"><?php esc_html_e( 'Defaults to this site\'s domain. You can check any other domain you manage. Common selectors (Google, Microsoft 365, Zoho, and others) are always checked.', 'authfix-email-authentication-check' ); ?></p>
				</form>
			</div>

			<?php
			if ( $result ) {
				$this->render_result( $result );
			}
			?>

			<p class="authfix-eac-fixkit">
				<?php esc_html_e( 'Want the exact DNS records to paste?', 'authfix-email-authentication-check' ); ?>
				<a href="<?php echo esc_url( 'https://authfix.app' ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'See the AuthFix Fix Kit.', 'authfix-email-authentication-check' ); ?></a>
			</p>
			<p class="authfix-eac-disclaimer"><?php esc_html_e( 'This plugin provides DNS information and general educational guidance. It is not legal advice and does not guarantee email deliverability. You are responsible for changes to your DNS. Always back up your current records before making changes.', 'authfix-email-authentication-check' ); ?></p>
		</div>
		<?php
	}

	/**
	 * Render a saved result.
	 *
	 * @param array $result Saved result.
	 * @return void
	 */
	private function render_result( array $result ) {
		$band       = in_array( $result['band'], array( 'green', 'yellow', 'red' ), true ) ? $result['band'] : 'red';
		$texts      = array(
			'green'  => array(
				__( 'Your domain is ready to send.', 'authfix-email-authentication-check' ),
				__( 'Your SPF, DKIM, and DMARC are set up correctly. That\'s what Gmail and Yahoo check for.', 'authfix-email-authentication-check' ),
			),
			'yellow' => array(
				__( 'Your domain is at risk. Fix it before it causes delivery problems.', 'authfix-email-authentication-check' ),
				__( 'You have at least one gap. It works today, but it\'s one provider change away from failing.', 'authfix-email-authentication-check' ),
			),
			'red'    => array(
				__( 'Your email is not protected. Fix this today.', 'authfix-email-authentication-check' ),
				__( 'You\'re missing a core record. Gmail and Yahoo now require senders to authenticate their email, and mail from domains missing these records is more likely to be rejected or sent to spam.', 'authfix-email-authentication-check' ),
			),
		);
		$report_url = 'https://authfix.app/check/' . rawurlencode( $result['domain'] ) . '?utm_source=wordpress-plugin';
		$checked_at = isset( $result['checked_at'] ) ? (int) $result['checked_at'] : 0;
		$cards      = array(
			'mx'    => __( 'MX (incoming mail)', 'authfix-email-authentication-check' ),
			'spf'   => __( 'SPF (allowed senders)', 'authfix-email-authentication-check' ),
			'dkim'  => __( 'DKIM (signatures)', 'authfix-email-authentication-check' ),
			'dmarc' => __( 'DMARC (policy and reports)', 'authfix-email-authentication-check' ),
		);
		?>
		<div class="authfix-eac-card authfix-eac-summary authfix-eac-band-<?php echo esc_attr( $band ); ?>">
			<div class="authfix-eac-score" role="img" aria-label="<?php /* translators: %d: score from 0 to 100. */ echo esc_attr( sprintf( __( 'Score %d out of 100', 'authfix-email-authentication-check' ), (int) $result['score'] ) ); ?>">
				<span class="authfix-eac-score-number"><?php echo esc_html( (string) (int) $result['score'] ); ?></span>
				<span class="authfix-eac-score-max">/100</span>
			</div>
			<div class="authfix-eac-summary-text">
				<p class="authfix-eac-domain"><?php echo esc_html( $result['domain'] ); ?></p>
				<h2><?php echo esc_html( $texts[ $band ][0] ); ?></h2>
				<p><?php echo esc_html( $texts[ $band ][1] ); ?></p>
				<?php if ( ! empty( $result['incomplete'] ) ) : ?>
					<p class="authfix-eac-note"><?php esc_html_e( 'A DNS lookup timed out, so this score is not a finished result. Re-check to try again.', 'authfix-email-authentication-check' ); ?></p>
				<?php endif; ?>
				<?php if ( ! empty( $result['not_found'] ) ) : ?>
					<p class="authfix-eac-note"><?php esc_html_e( 'Domain not found. Check the spelling or register it first.', 'authfix-email-authentication-check' ); ?></p>
				<?php endif; ?>
				<p class="authfix-eac-meta">
					<?php
					if ( $checked_at > 0 ) {
						/* translators: %s: date and time of the last check. */
						echo esc_html( sprintf( __( 'Last checked %s', 'authfix-email-authentication-check' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $checked_at ) ) );
					}
					if ( ! empty( $result['selector'] ) ) {
						echo ' &middot; ';
						/* translators: %s: custom DKIM selector. */
						echo esc_html( sprintf( __( 'Custom selector: %s', 'authfix-email-authentication-check' ), $result['selector'] ) );
					}
					?>
				</p>
				<div class="authfix-eac-actions">
					<form method="post" action="<?php echo esc_url( admin_url( 'tools.php?page=' . self::PAGE_SLUG ) ); ?>">
						<?php wp_nonce_field( self::NONCE_ACTION, self::NONCE_FIELD ); ?>
						<input type="hidden" name="authfix_eac_domain" value="<?php echo esc_attr( $result['domain'] ); ?>" />
						<input type="hidden" name="authfix_eac_selector" value="<?php echo esc_attr( isset( $result['selector'] ) ? (string) $result['selector'] : '' ); ?>" />
						<button type="submit" name="authfix_eac_submit" value="recheck" class="button" <?php disabled( ! $this->checker->dns_available() ); ?>><?php esc_html_e( 'Re-check', 'authfix-email-authentication-check' ); ?></button>
					</form>
					<a class="authfix-eac-report-link" href="<?php echo esc_url( $report_url ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'View full report on AuthFix', 'authfix-email-authentication-check' ); ?><span class="screen-reader-text"> <?php esc_html_e( '(opens in a new tab)', 'authfix-email-authentication-check' ); ?></span></a>
				</div>
			</div>
		</div>

		<div class="authfix-eac-grid">
			<?php
			foreach ( $cards as $key => $label ) {
				if ( isset( $result[ $key ] ) && is_array( $result[ $key ] ) ) {
					$this->render_card( $key, $label, $result[ $key ] );
				}
			}
			?>
		</div>
		<?php
	}

	/**
	 * Render one record card.
	 *
	 * @param string $key   mx, spf, dkim or dmarc.
	 * @param string $label Card label.
	 * @param array  $card  Card data.
	 * @return void
	 */
	private function render_card( $key, $label, array $card ) {
		$statuses = array(
			'pass' => array( 'green', __( 'Pass', 'authfix-email-authentication-check' ) ),
			'warn' => array( 'yellow', __( 'Warning', 'authfix-email-authentication-check' ) ),
			'fail' => array( 'red', __( 'Fail', 'authfix-email-authentication-check' ) ),
		);
		$status   = isset( $card['status'], $statuses[ $card['status'] ] ) ? $statuses[ $card['status'] ] : $statuses['fail'];
		$record   = isset( $card['record'] ) && '' !== $card['record'] ? (string) $card['record'] : __( 'Not found', 'authfix-email-authentication-check' );
		?>
		<div class="authfix-eac-card authfix-eac-record authfix-eac-status-<?php echo esc_attr( $status[0] ); ?>">
			<div class="authfix-eac-record-head">
				<h3><?php echo esc_html( $label ); ?></h3>
				<span class="authfix-eac-badge authfix-eac-badge-<?php echo esc_attr( $status[0] ); ?>"><?php echo esc_html( $status[1] ); ?></span>
			</div>
			<p class="authfix-eac-record-title"><?php echo esc_html( isset( $card['title'] ) ? $card['title'] : '' ); ?></p>
			<p><?php echo esc_html( isset( $card['message'] ) ? $card['message'] : '' ); ?></p>
			<pre class="authfix-eac-raw"><code><?php echo esc_html( $record ); ?></code></pre>
			<?php if ( 'spf' === $key && isset( $card['lookup_count'] ) ) : ?>
				<p class="authfix-eac-meta">
					<?php
					/* translators: 1: number of DNS lookups, 2: lookup limit. */
					echo esc_html( sprintf( __( 'DNS lookups: %1$d of %2$d allowed', 'authfix-email-authentication-check' ), (int) $card['lookup_count'], AuthFix_Checker::SPF_LOOKUP_LIMIT ) );
					?>
				</p>
			<?php endif; ?>
			<?php if ( 'dkim' === $key && ! empty( $card['selectors_checked'] ) ) : ?>
				<p class="authfix-eac-meta">
					<?php
					/* translators: %d: number of DKIM selectors checked. */
					echo esc_html( sprintf( __( 'Selectors checked: %d', 'authfix-email-authentication-check' ), count( $card['selectors_checked'] ) ) );
					?>
				</p>
			<?php endif; ?>
		</div>
		<?php
	}
}

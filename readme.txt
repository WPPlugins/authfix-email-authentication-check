=== AuthFix: Email Authentication Check ===
Contributors: authfix
Tags: email, spf, dkim, dmarc, dns
Requires at least: 6.0
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Check your domain's MX, SPF, DKIM, and DMARC records from WP Admin. DNS lookups run on your own server.

== Description ==

AuthFix: Email Authentication Check shows how your domain's email authentication is set up, right inside WordPress. Go to **Tools > Email Authentication**, and the plugin looks up your domain's DNS records using your server's own PHP DNS functions. No account is needed, and the plugin does not send HTTP or API requests to AuthFix or any other web service.

The check covers:

* **MX** - whether the domain can receive replies and bounces, and whether there is a backup mail server.
* **SPF** - a missing record, more than one SPF record, syntax errors, `include:` targets that do not exist, loops, and more than 10 DNS lookups.
* **DKIM** - common selectors used by Google Workspace, Microsoft 365, Zoho, Mailchimp Transactional, Mailgun, SendGrid, HubSpot, Klaviyo, SparkPost, and others, plus an optional custom selector you can enter.
* **DMARC** - a missing record at `_dmarc.yourdomain`, more than one record, `p=none`, `p=quarantine`, or `p=reject`, partial `pct=`, and a missing `rua=` reporting address.

You get a score from 0 to 100, a green, yellow, or red status for each record, and a plain-English explanation of each issue. The last result is saved so you can come back to it, and a Re-check button runs the check again after you change your DNS.

By default the plugin checks the domain of your site's home URL. You can also check any other domain you manage, such as a separate sending domain.

The plugin only reads DNS. It never changes your DNS records. It adds nothing to your public site, shows no notices outside its own page, and does not track you.

This plugin provides DNS information and general educational guidance. It is not legal advice and does not guarantee email deliverability.

== External services ==

This plugin makes no HTTP or API requests to AuthFix or to any other third-party web service.

When you run a check, the plugin performs standard DNS lookups from your WordPress server with PHP's built-in `dns_get_record()` function. Like any DNS lookup, these queries send the domain name being looked up, together with the DNS labels that identify each record being checked (for example `_dmarc.yourdomain` for DMARC, `<selector>._domainkey.yourdomain` for DKIM, and the `include:` or `redirect` targets followed for SPF, as well as the MX query for the domain), to the DNS resolvers configured on your server and, through them, to the domain's authoritative DNS servers. This is a normal part of how DNS works. The plugin does not send this information to AuthFix.

The plugin page contains optional links that you can choose to click. Your browser contacts authfix.app only if you click one of them:

* **View full report on AuthFix** opens `https://authfix.app/check/<domain>?utm_source=wordpress-plugin` in a new browser tab. Clicking it sends the domain name you checked (as part of the URL) from your browser to AuthFix, which runs its own public check of that domain's DNS records.
* **See the AuthFix Fix Kit** and, if your host has disabled DNS functions, the fallback link both open `https://authfix.app` in a new browser tab. No domain or site data is included in these links.

The service is provided by AuthFix.

* Service: https://authfix.app
* Terms of Service: https://authfix.app/terms
* Privacy Policy: https://authfix.app/privacy

== Installation ==

1. In WP Admin, go to **Plugins > Add New**, search for "AuthFix: Email Authentication Check", then click **Install Now** and **Activate**. Or upload the plugin zip under **Plugins > Add New > Upload Plugin**.
2. Go to **Tools > Email Authentication**.
3. Confirm the domain (it defaults to your site's domain), optionally enter a custom DKIM selector, and click **Check domain**.

Only users with the `manage_options` capability (Administrators) can see the page or run checks.

== Frequently Asked Questions ==

= Does this plugin send my data anywhere? =

Checks use DNS, so some information does leave your server. When you run a check, your WordPress server performs standard DNS lookups. Those lookups send the domain name being queried, and the DNS lookup labels for the records being checked (such as the domain itself for MX and SPF, `_dmarc.<domain>` for DMARC, and `<selector>._domainkey.<domain>` for DKIM), to the DNS resolvers configured on your server and to the domain's authoritative DNS servers. This is the same information any DNS lookup sends, and it goes only to DNS infrastructure, not to AuthFix.

The plugin's PHP code does not send HTTP or API requests to AuthFix or to any other third-party web service. Your browser contacts authfix.app only if you click an optional link on the plugin page. If you click "View full report on AuthFix", your browser opens authfix.app with the domain name in the address. See "External services" above.

= Does it change my DNS? =

No. It only reads public DNS records. You make any changes at your DNS host or domain registrar.

= Why does it say no DKIM was found when I have DKIM? =

DKIM keys live under a "selector" name that your email provider chooses. The plugin checks the most common selectors. If your provider uses a different one, enter it in the **Custom DKIM selector** field. You can find the selector in your provider's DKIM settings or in the `s=` value of the DKIM-Signature header of an email you sent.

= What if my host disables dns_get_record()? =

Some hosts disable PHP DNS functions. In that case the plugin shows a notice and does not run checks. It never falls back to a remote API. You can ask your host to enable the function, or run the free check in your browser at authfix.app.

= How is the score calculated? =

The score starts at 100. A missing or invalid DMARC record removes 40 points, `p=none` removes 10, and a missing `rua=` reporting address removes 5. A missing or broken SPF record removes 30 points, and a soft fail (`~all`) removes 10. A missing DKIM key removes 20 points. MX is shown separately and does not change the score. 85 and above is green, 60 to 84 is yellow, and below 60 is red.

= Will a perfect score make my email reach the inbox? =

No tool can promise that. Inbox placement also depends on your sending reputation, content, and the receiving provider. Correct SPF, DKIM, and DMARC records are a baseline that Gmail and Yahoo check for.

= Can I check a domain other than my site's? =

Yes. Type any domain you manage into the Domain field.

= Does it work on multisite? =

Yes. Each site has its own Tools > Email Authentication page and saved result. Uninstalling removes the saved result from every site.

== Screenshots ==

1. The Tools > Email Authentication page with a 0-100 score and a green, yellow, or red status for MX, SPF, DKIM, and DMARC.
2. A domain with problems, showing plain-English explanations for each issue and the Re-check button.
3. The notice shown when your host has disabled dns_get_record(). The plugin does not fall back to any remote service.

== Changelog ==

= 1.0.0 =
* Initial release: local MX, SPF, DKIM, and DMARC checks with a 0-100 score, saved last result, and Re-check.
* Clarified in the readme that DNS lookups send the queried domain name and record labels to the server's DNS resolvers and authoritative DNS servers.

== Upgrade Notice ==

= 1.0.0 =
Initial release.

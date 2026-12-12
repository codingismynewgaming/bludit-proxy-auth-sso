# Proxy Auth SSO for Bludit

Single sign-on for the [Bludit](https://www.bludit.com) admin area (tested with Bludit 3.22).
If your reverse proxy has already authenticated the visitor (Tinyauth, Authelia, Authentik, oauth2-proxy, Pocket ID via a forward-auth layer, ...) and passes the identity in a request header, this plugin logs the visitor into Bludit automatically. No second login form.

Bludit has no OIDC support. This plugin does not add one. It trusts a header from your proxy, so the proxy setup below is part of the security model.

## How it works

1. The proxy authenticates the visitor for `/admin` and `/admin/*`.
2. The proxy sets an identity header (default `Remote-Email`) and a shared secret header.
3. The plugin runs in Bludit's `beforeAdminLoad` hook, before the login form is shown. It checks the secret (constant time), the email allow list and the target account, then starts the normal Bludit session.
4. Without valid headers, the normal Bludit login form still works.

## Installation

1. Copy the `proxy-auth-sso` folder to `bl-plugins/` of your Bludit installation.
2. Activate the plugin in the Bludit admin area (Plugins).
3. Open the plugin settings and fill in the fields below, or edit `bl-content/databases/plugins/proxy-auth-sso/db.php`.
4. Configure the proxy (see below). Test in a private browser window.

## Settings

| Field | Default | Meaning |
|---|---|---|
| `enabled` | off | Master switch. |
| `headerName` | `Remote-Email` | Request header with the authenticated email. Converted to `HTTP_REMOTE_EMAIL`. |
| `allowedEmails` | empty | Comma separated allow list, case-insensitive. Required when `targetUsername` is set. |
| `targetUsername` | empty | Bludit user to log in as. Empty: match the email of a Bludit user (email field in the user profile). |
| `sharedSecretHeader` | `X-Proxy-Auth-Secret` | Header your proxy adds. Empty disables the check (not recommended). |
| `sharedSecretValue` | empty | Random secret, at least 32 characters, compared with `hash_equals()`. If a header name is set but the value is empty, the plugin refuses all logins. |
| `logoutRedirectUrl` | empty | Optional. `/admin/logout` ends the Bludit session and redirects here (for example the logout page of your proxy). Without it, logout would redirect to `/admin/` and the proxy would log you in again. |

Generate a secret with `openssl rand -hex 32`.

## Caddy with Tinyauth

```caddyfile
blog.example.com {
	root * /var/www/bludit
	encode zstd gzip

	@bludit_admin path /admin /admin/*
	handle @bludit_admin {
		route {
			# 1. Never trust identity or secret headers sent by a client
			request_header -Remote-Email
			request_header -Remote-User
			request_header -X-Proxy-Auth-Secret

			# 2. Authenticate with the proxy
			forward_auth tinyauth:3000 {
				uri /api/auth/caddy
				copy_headers Remote-Email
			}

			# 3. Add the shared secret after authentication succeeded
			request_header X-Proxy-Auth-Secret "paste-your-random-secret-here"

			php_fastcgi unix//run/php/php-fpm.sock
		}
	}

	handle {
		php_fastcgi unix//run/php/php-fpm.sock
		file_server
	}
}
```

Keep the secret out of the Caddyfile if you share it: put the `request_header` line into a separate file and `import` it. Use `route { }` so the directives run in the written order.

## Authelia

```caddyfile
forward_auth authelia:9091 {
	uri /api/authz/forward-auth
	copy_headers Remote-User Remote-Groups Remote-Email Remote-Name
}
```

Authelia sends `Remote-Email`, so the default `headerName` works.

## Authentik

```caddyfile
forward_auth authentik-outpost:9000 {
	uri /outpost.goauthentik.io/auth/caddy
	copy_headers X-Authentik-Email X-Authentik-Username
	trusted_proxies private_ranges
}
```

Set `headerName` to `X-Authentik-Email` and strip that header at the beginning of the route as well.

## Other proxies

Any proxy works if it (a) authenticates before the request reaches PHP, (b) removes client supplied copies of the identity and secret headers, and (c) sets the headers only for authenticated requests. With nginx, use `auth_request`, `auth_request_set` and `fastcgi_param HTTP_REMOTE_EMAIL $upstream_http_remote_email;`. Setting a `fastcgi_param` overwrites any client header of the same name.

## Security notes

* **Strip the headers.** If a client can send `Remote-Email` directly to PHP-FPM, anyone could log in. Strip the identity header and the secret header at the start of the `/admin` handler.
* **Use the shared secret.** It protects you if a misconfiguration lets a request skip the proxy or if another service can reach PHP-FPM or the web server port directly.
* **Never expose the web server port or PHP-FPM socket** to untrusted networks without the proxy in front.
* **Always set an allow list** when you use a fixed `targetUsername`. Without an allow list the plugin refuses to log in, because otherwise every user the proxy knows would become that Bludit user.
* Scripts or API clients that log in to Bludit with username and password should bypass the proxy with a separate, secret request header in your proxy rules. The plugin does nothing for those requests, so the Bludit login stays required.
* `db.php` contains the secret. Keep it readable only for the web server user (`chmod 640`) and make sure `bl-content/databases/` is not served by your web server.
* Logging out of Bludit does not log you out of the proxy session. Use `logoutRedirectUrl`.

## Compatibility

Bludit 3.x. Tested with Bludit 3.22.0 and PHP 8.3.

## License

MIT, see [LICENSE](LICENSE).

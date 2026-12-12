<?php defined('BLUDIT') or die('Bludit CMS.');

/**
 * Proxy Auth SSO for Bludit
 *
 * Logs a user into the Bludit admin area when a trusted reverse proxy
 * (Tinyauth, Authelia, Authentik, oauth2-proxy, ...) has already authenticated
 * the visitor and passes the identity in a request header.
 *
 * Security model: the plugin only trusts the identity header if the request also
 * carries a shared secret header that only your proxy can set (recommended), and
 * the proxy must strip both headers from incoming client requests.
 */
class pluginProxyAuthSso extends Plugin
{
	public function init()
	{
		$this->dbFields = array(
			'enabled' => false,
			'headerName' => 'Remote-Email',
			'allowedEmails' => '',
			'targetUsername' => '',
			'sharedSecretHeader' => 'X-Proxy-Auth-Secret',
			'sharedSecretValue' => '',
			'logoutRedirectUrl' => ''
		);
	}

	// ------------------------------------------------------------------
	// Settings form
	// ------------------------------------------------------------------
	public function form()
	{
		global $L;

		$html = '<div class="alert alert-primary" role="alert">' . $this->description() . '</div>';
		$html .= '<div class="alert alert-warning" role="alert">' . $L->get('security-note') . '</div>';

		$html .= '<div class="form-group">';
		$html .= '<label for="enabled">' . $L->get('enabled') . '</label>';
		$html .= '<select id="enabled" name="enabled" class="form-control">';
		$html .= '<option value="true"' . ($this->getValue('enabled') ? ' selected' : '') . '>' . $L->get('enabled-yes') . '</option>';
		$html .= '<option value="false"' . (!$this->getValue('enabled') ? ' selected' : '') . '>' . $L->get('enabled-no') . '</option>';
		$html .= '</select></div>';

		$html .= $this->field('headerName', 'header-name', 'header-name-tip', 'text');
		$html .= $this->field('allowedEmails', 'allowed-emails', 'allowed-emails-tip', 'text');
		$html .= $this->field('targetUsername', 'target-username', 'target-username-tip', 'text');
		$html .= $this->field('sharedSecretHeader', 'secret-header', 'secret-header-tip', 'text');
		$html .= $this->field('sharedSecretValue', 'secret-value', 'secret-value-tip', 'password');
		$html .= $this->field('logoutRedirectUrl', 'logout-url', 'logout-url-tip', 'text');

		return $html;
	}

	private function field($name, $label, $tip, $type)
	{
		global $L;
		$html = '<div class="form-group">';
		$html .= '<label for="' . $name . '">' . $L->get($label) . '</label>';
		$html .= '<input id="' . $name . '" name="' . $name . '" type="' . $type . '" class="form-control" autocomplete="off" value="' . $this->getValue($name) . '">';
		$html .= '<small class="form-text text-muted">' . $L->get($tip) . '</small>';
		$html .= '</div>';
		return $html;
	}

	// ------------------------------------------------------------------
	// Hook: runs before the admin controller, also before the login form
	// ------------------------------------------------------------------
	public function beforeAdminLoad()
	{
		global $login;
		global $url;
		global $security;

		if (!$this->getValue('enabled')) {
			return;
		}

		$slug = $url->slug();

		// Logout: end the Bludit session and send the browser to the proxy logout,
		// otherwise Bludit would redirect to /admin/ and the proxy would log in again.
		$logoutUrl = trim($this->getValue('logoutRedirectUrl', false));
		if ($slug === 'logout' && $logoutUrl !== '' && preg_match('#^https?://#i', $logoutUrl)) {
			$login->logout();
			header('Location: ' . $logoutUrl, true, 302);
			exit(0);
		}

		if ($login->isLogged()) {
			return;
		}

		$username = $this->resolveUsername();
		if ($username === null) {
			return;
		}

		try {
			$user = new User($username);
		} catch (Exception $e) {
			return;
		}
		// Disabled users have the password "!"
		if ($user->password() === '!') {
			return;
		}

		$login->setLogin($username, $user->role());
		$security->generateTokenCSRF();
		Log::set(__METHOD__ . LOG_SEP . 'Proxy SSO login for user [' . $username . ']');

		// Return to the requested admin page on GET, otherwise to the dashboard
		$target = HTML_PATH_ADMIN_ROOT . 'dashboard';
		if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET' && $slug !== 'login') {
			$uri = $_SERVER['REQUEST_URI'] ?? '';
			if (strpos($uri, HTML_PATH_ADMIN_ROOT) === 0 && !preg_match('#[\r\n\\\\]#', $uri)) {
				$target = $uri;
			}
		}
		Redirect::url($target, 302);
	}

	// ------------------------------------------------------------------
	// Helpers
	// ------------------------------------------------------------------

	// Converts a header name like "Remote-Email" into "HTTP_REMOTE_EMAIL".
	// Returns null for empty or invalid names.
	private function serverKey($name)
	{
		$name = trim((string)$name);
		if ($name === '' || !preg_match('/^[A-Za-z0-9-]+$/', $name)) {
			return null;
		}
		return 'HTTP_' . strtoupper(str_replace('-', '_', $name));
	}

	// Returns the Bludit username to log in, or null if the request is not trusted
	private function resolveUsername()
	{
		// 1. Shared secret (if configured)
		$secretHeaderRaw = trim((string)$this->getValue('sharedSecretHeader', false));
		$secretValue = (string)$this->getValue('sharedSecretValue', false);
		if ($secretHeaderRaw !== '' || $secretValue !== '') {
			$secretKey = $this->serverKey($secretHeaderRaw);
			if ($secretKey === null || $secretValue === '') {
				// Misconfiguration (invalid header name, missing header name, or missing value): fail closed.
				return null;
			}
			$given = isset($_SERVER[$secretKey]) ? (string)$_SERVER[$secretKey] : '';
			if ($given === '' || !hash_equals($secretValue, $given)) {
				return null;
			}
		}

		// 2. Identity header
		$emailKey = $this->serverKey($this->getValue('headerName', false));
		if ($emailKey === null || empty($_SERVER[$emailKey])) {
			return null;
		}
		$email = strtolower(trim((string)$_SERVER[$emailKey]));
		if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
			return null;
		}

		// 3. Allow list
		$allowed = array();
		foreach (explode(',', (string)$this->getValue('allowedEmails', false)) as $item) {
			$item = strtolower(trim($item));
			if ($item !== '') {
				$allowed[] = $item;
			}
		}
		if (!empty($allowed) && !in_array($email, $allowed, true)) {
			return null;
		}

		// 4. Bludit user: fixed username, or match by the Bludit user email
		$target = trim((string)$this->getValue('targetUsername', false));
		if ($target !== '') {
			// A fixed account without an allow list would let every proxy user in
			if (empty($allowed)) {
				return null;
			}
			return $target;
		}

		global $users;
		foreach ($users->keys() as $username) {
			$userDB = $users->getUserDB($username);
			if ($userDB !== false && strtolower(trim($userDB['email'])) === $email) {
				return $username;
			}
		}
		return null;
	}
}

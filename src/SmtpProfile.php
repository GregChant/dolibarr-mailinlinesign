<?php
declare(strict_types=1);
namespace MailInlineSign;
require_once __DIR__.'/Routing.php';

/**
 * Select credentials for the effective sender without changing Dolibarr globals.
 */
final class SmtpProfile
{
	private string $key;

	/**
	 * Bind to a user loaded by Dolibarr or to a managed certificate address.
	 *
	 * @param Vault $vault Current entity
	 * @param int $owner User id or zero for a shared profile
	 * @param string $from Sender address
	 */
	public function __construct(private Vault $vault, private int $owner, private string $from)
	{
		$this->key = $owner ? 'smtp:'.$owner : 'smtp:0:'.$from;
	}

	/**
	 * Validate access independently of submitted fields.
	 *
	 * @return void
	 */
	private function authorize(): void
	{
		global $user;
		$personal = $this->owner > 0 && (int) $user->id === $this->owner && Policy::allowed('sign')
			&& strtolower(trim((string) $user->email)) === $this->from;
		$admin = Policy::allowed('certificates') && ($this->owner > 0
			|| (Policy::allowed('delegate') && isset($this->vault->profiles()[$this->from])));
		if ($this->vault->legacy || (!$personal && !$admin) || !isHTTPS() || !Policy::recent()) {
			throw new \DomainException('Vérifiez vos droits, HTTPS et la connexion de moins de cinq minutes.');
		}
	}

	/**
	 * Read the native configuration for ordinary outbound mail.
	 *
	 * @return string
	 */
	private static function suffix(): string
	{
		$mode = getDolGlobalString('MAIN_MAIL_SENDMODE_STANDARD');
		return $mode && $mode !== 'default' ? '_STANDARD' : '';
	}

	/**
	 * Never read or copy a global password into the profile.
	 *
	 * @return array
	 */
	public static function defaults(): array
	{
		$suffix = self::suffix();
		$security = getDolGlobalInt('MAIN_MAIL_EMAIL_STARTTLS'.$suffix) ? 'starttls'
			: (getDolGlobalInt('MAIN_MAIL_EMAIL_TLS'.$suffix) ? 'tls' : '');
		return [
			'host'=>strtolower(trim(getDolGlobalString('MAIN_MAIL_SMTP_SERVER'.$suffix) ?: (string) ini_get('SMTP'))),
			'port'=>getDolGlobalInt('MAIN_MAIL_SMTP_PORT'.$suffix) ?: (int) ini_get('smtp_port'),
			'security'=>$security,
		];
	}

	/**
	 * Read the effective native password authentication method.
	 *
	 * @return string
	 */
	public static function authentication(): string
	{
		$suffix = self::suffix();
		$auth = getDolGlobalString('MAIN_MAIL_SMTPS_AUTH_TYPE'.$suffix) ?: 'LOGIN';
		if (getDolGlobalString('MAIN_MAIL_SENDMODE'.$suffix) !== 'smtps' || !in_array($auth, ['LOGIN', 'PLAIN'], true)
			|| (!method_exists(\SMTPs::class, 'setAuthType') && $auth !== (getDolGlobalString('MAIN_MAIL_SMTPS_AUTH_TYPE') ?: 'LOGIN'))) {
			throw new \DomainException('Sélectionnez SMTP/SMTPS avec sockets et une authentification LOGIN ou PLAIN dans Dolibarr.');
		}
		return $auth;
	}

	/**
	 * Return editable metadata only.
	 *
	 * @return array|null
	 */
	public function current(): ?array
	{
		$this->authorize();
		return $this->vault->smtpSettings($this->key);
	}

	/**
	 * Prepare a credential replacement. Passwords are never implicitly reused.
	 *
	 * @param string $mode Inherit server or override it
	 * @param string $login Mailbox login
	 * @param array $server Optional server override and account routing
	 * @param string $password New password
	 * @return array
	 */
	public function prepare(string $mode, string $login, array $server, string $password): array
	{
		$this->authorize();
		self::authentication();
		if (!$this->owner && empty($this->vault->profiles()[$this->from]['users'])) {
			throw new \DomainException('Ajoutez au moins un signataire autorisé avant de partager le compte SMTP.');
		}
		if (!filter_var($this->from, FILTER_VALIDATE_EMAIL) || !in_array($mode, ['credentials', 'custom'], true)
			|| !preg_match('/\A[^\x00-\x20\x7f]{1,254}\z/D', $login) || empty($password) || strlen($password) > 1024
			|| str_contains($password, "\0") || !preg_match('//u', $password)) {
			throw new \DomainException('Saisissez une adresse valide, un identifiant et le mot de passe de la boîte mail.');
		}
		$routing = Routing::prepare($server, $this->vault->smtpSettings($this->key) ?? [], $this->from);
		$server = $mode === 'credentials' ? self::defaults() : $server;
		$settings = [
			'mode'=>$mode, 'from'=>$this->from, 'login'=>$login,
			'host'=>strtolower(trim((string) ($server['host'] ?? ''))),
			'port'=>(int) ($server['port'] ?? 0), 'security'=>$server['security'] ?? '',
		];
		return self::effective($settings + $routing);
	}

	/**
	 * Follow port and TLS changes, but require fresh credentials for a new host.
	 *
	 * @param array $settings Account metadata
	 * @return array
	 */
	public static function effective(array $settings): array
	{
		Routing::bounce($settings);
		if ($settings['mode'] === 'credentials') {
			$defaults = self::defaults();
			if ($settings['host'] !== $defaults['host']) {
				throw new \DomainException('Le serveur SMTP a changé. Vérifiez le nom du serveur puis saisissez à nouveau le mot de passe.');
			}
			$settings = $defaults + $settings;
		}
		if (!filter_var($settings['host'], FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
			|| !preg_match('/\.[a-z]{2,63}$/D', $settings['host']) || !in_array($settings['port'], [465, 587, 2525], true)
			|| !in_array($settings['security'], ['tls', 'starttls'], true)) {
			throw new \DomainException('Indiquez un nom de serveur public, le port 465, 587 ou 2525 et une connexion chiffrée.');
		}
		return $settings;
	}

	/**
	 * Store a validated configuration with a new secret.
	 *
	 * @param array $settings Settings
	 * @param string $password SMTP secret
	 * @return void
	 */
	public function save(array $settings, string $password): void
	{
		$settings = $this->prepare($settings['mode'], $settings['login'], $settings, $password);
		$this->vault->checkStorage();
		$this->vault->updateSmtp($this->key, $settings, $password);
		Policy::audit('smtp.saved', $this->from, [$this->owner]);
	}

	/**
	 * Explicitly restore default routing for this account.
	 *
	 * @return void
	 */
	public function remove(): void
	{
		$this->authorize();
		$current = $this->vault->smtpSettings($this->key);
		if (!Policy::allowed('certificates') && (!empty($current['bcc']) || ($current['bounceMode'] ?? 'sender') !== 'sender')) {
			throw new \DomainException('Demandez à un administrateur de retirer ce compte avec ses règles de copie et de retour.');
		}
		$this->vault->updateSmtp($this->key, null, '');
		Policy::audit('smtp.removed', $this->from, [$this->owner]);
	}

	/**
	 * Authorize shared senders before personal accounts, then use native defaults.
	 *
	 * @param Vault $vault Current vault
	 * @param string $from Effective sender
	 * @return string|null
	 */
	public static function selected(Vault $vault, string $from): ?string
	{
		global $user;
		$key = 'smtp:0:'.$from;
		if ($vault->smtpSettings($key)) {
			Policy::authorize($vault->profiles()[$from] ?? ['users'=>[]]);
		} else {
			$key = 'smtp:'.((int) ($user->id ?? 0));
			$personal = $vault->smtpSettings($key);
			if (!$personal) {
				return null;
			}
			$email = strtolower(trim((string) ($user->email ?? '')));
			if ($email !== $from && $personal['from'] !== $from) {
				return null;
			}
			if (!Policy::allowed('sign') || $email !== $from || $personal['from'] !== $from) {
				throw new \DomainException('Vérifiez votre adresse et vos droits SMTP.');
			}
		}
		self::authentication();
		self::effective($vault->smtpSettings($key));
		return $key;
	}
}

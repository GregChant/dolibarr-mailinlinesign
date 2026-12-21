<?php
declare(strict_types=1);
namespace MailInlineSign;
require_once __DIR__.'/Policy.php';
require_once __DIR__.'/SmtpStorage.php';

/**
 * Manage per-entity encrypted profiles and separate protection keys.
 */
final class Vault
{
	use SmtpStorage;

	private const NAME = 'MAILINLINESIGN_VAULT_SECRET';
	private string $reference;
	private array $entries = [];
	public bool $legacy = false;

	/**
	 * Load public metadata without opening signing keys.
	 *
	 * @param int $entity Current entity identifier
	 */
	public function __construct(private int $entity)
	{
		global $conf;
		if ($entity < 1 || $entity !== (int) $conf->entity) {
			throw new \RuntimeException();
		}
		$this->reference = getDolGlobalString(self::NAME);
		if ($this->reference === '') {
			$dir = DOL_DATA_ROOT.'/.mailinlinesign-'.$entity;
			if (isset($conf->global->{self::NAME}) || is_link($dir)
				|| (file_exists($dir) && glob(self::directory($entity, false).'/*.bin') !== [])) {
				throw new \DomainException('Référence du coffre absente. Envois standard bloqués. Restaurez la configuration.');
			}
			return;
		}
		if (!preg_match('/^[a-f0-9]{32}:[a-f0-9]{64}(:3)?$/D', $this->reference)) {
			throw new \RuntimeException();
		}
		$this->legacy = !str_ends_with($this->reference, ':3');
		if (!$this->legacy) {
			$this->entries = $this->load();
		}
	}

	/**
	 * Authenticate the index and verify its tenant and format.
	 *
	 * @return array
	 */
	private function load(): array
	{
		[$id, $key] = explode(':', $this->reference);
		$file = self::directory($this->entity, false).'/'.$id.'.bin';
		$record = self::open(self::read($file, 16777216), hex2bin($key));
		if ($record['entity'] !== $this->entity || !is_array($record['entries'])
			|| ($record['version'] ?? 2) !== ($this->legacy ? 2 : 3)) {
			throw new \RuntimeException();
		}
		return $record['entries'];
	}

	/**
	 * Resolve the protected directory for the current entity.
	 *
	 * @param int $entity Current entity identifier
	 * @param bool $create Create the directory when missing
	 * @return string
	 */
	public static function directory(int $entity, bool $create): string
	{
		$root = realpath(DOL_DATA_ROOT);
		if (!$root || $entity < 1) {
			throw new \RuntimeException();
		}
		$dir = $root.'/.mailinlinesign-'.$entity;
		self::outsideWeb($dir);
		if ($create && !file_exists($dir)) {
			mkdir($dir, 0700);
		}
		self::privateDirectory($dir);
		return $dir;
	}

	/**
	 * Reject storage under a public document root.
	 *
	 * @param string $dir Directory to check
	 * @return void
	 */
	private static function outsideWeb(string $dir): void
	{
		foreach (array_filter([DOL_DOCUMENT_ROOT, $_SERVER['DOCUMENT_ROOT'] ?? '', dirname(__DIR__)]) as $root) {
			$web = realpath($root);
			if ($web && str_starts_with($dir.'/', rtrim($web, '/').'/')) {
				throw new \DomainException('Placez le stockage privé hors de la racine web.');
			}
		}
	}

	/**
	 * Require an existing private directory without symbolic links.
	 *
	 * @param string $dir Directory to check
	 * @return void
	 */
	private static function privateDirectory(string $dir): void
	{
		if (realpath($dir) !== $dir || !is_dir($dir) || !is_readable($dir) || (fileperms($dir) & 0077)) {
			throw new \DomainException('Vérifiez le répertoire privé et ses droits (0700).');
		}
	}

	/**
	 * Check storage permissions without writing on the administration GET request.
	 *
	 * @return void
	 */
	public function checkStorage(): void
	{
		$dir = DOL_DATA_ROOT.'/.mailinlinesign-'.$this->entity;
		$root = realpath(DOL_DATA_ROOT);
		if (!$root || !is_writable($root)) {
			throw new \DomainException('Le dossier des documents doit être accessible en écriture.');
		}
		self::outsideWeb($root);
		if (file_exists($dir) && !is_writable(self::directory($this->entity, false))) {
			throw new \DomainException('Le coffre des certificats est en lecture seule.');
		}
		self::protectionDirectory(false);
	}

	/**
	 * Locate a profile key outside the document storage.
	 *
	 * @param string $id Random file identifier
	 * @return string
	 */
	private function keyPath(string $id): string
	{
		if (!preg_match('/^[0-9a-f]{32}$/D', $id)) {
			throw new \RuntimeException();
		}
		return self::protectionDirectory().'/mis-'.$this->entity.'-'.$id.'.key';
	}

	/**
	 * Use an existing server location or a private sibling of Dolibarr documents.
	 *
	 * @param bool $create Allow creation on a write operation
	 * @return string
	 */
	public static function protectionDirectory(bool $create = true): string
	{
		$root = realpath(DOL_DATA_ROOT);
		if (!$root || $root === '/') {
			throw new \DomainException('Répertoire de documents inaccessible.');
		}
		$custom = defined('MAILINLINESIGN_PROTECTION_DIR');
		$dir = $custom ? MAILINLINESIGN_PROTECTION_DIR : dirname($root).'/.mailinlinesign-keys-'.substr(hash('sha256', $root), 0, 20);
		if (!is_string($dir) || !$dir || str_starts_with($dir.'/', $root.'/')) {
			throw new \DomainException('Configurez MAILINLINESIGN_PROTECTION_DIR hors des documents et du site.');
		}
		self::outsideWeb($dir);
		if (!$custom && !$create && !file_exists($dir) && !is_link($dir) && is_writable(dirname($dir))) {
			return $dir;
		}
		if (!$custom && !is_dir($dir) && !@mkdir($dir, 0700) && !is_dir($dir)) {
			throw new \DomainException('Création du dossier de clés impossible à côté des documents. Vérifiez les droits PHP et open_basedir.');
		}
		self::privateDirectory($dir);
		if (!is_writable($dir)) {
			throw new \DomainException('Le dossier privé des clés est en lecture seule.');
		}
		return $dir;
	}

	/**
	 * Read a restricted local file.
	 *
	 * @param string $file File or upload information
	 * @param int $max Maximum size in bytes
	 * @return string
	 */
	private static function read(string $file, int $max): string
	{
		clearstatcache(true, $file);
		if (realpath($file) !== $file || !is_file($file) || (fileperms($file) & 0077) || filesize($file) > $max) {
			throw new \RuntimeException();
		}
		return file_get_contents($file);
	}

	/**
	 * Write a private file and check the byte count.
	 *
	 * @param string $file File or upload information
	 * @param string $bytes Contents to store
	 * @return void
	 */
	private static function write(string $file, string $bytes): void
	{
		$handle = fopen($file, 'xb');
		if (!$handle) {
			throw new \RuntimeException();
		}
		try {
			if (!chmod($file, 0600) || fwrite($handle, $bytes) !== strlen($bytes) || !fsync($handle)) {
				unlink($file);
				throw new \RuntimeException();
			}
		} finally {
			fclose($handle);
		}
	}

	/**
	 * Encrypt and authenticate a record with a fresh nonce.
	 *
	 * @param array $record Record to protect
	 * @param string $key Protection key
	 * @return string
	 */
	private static function seal(array $record, string $key): string
	{
		$nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
		$json = json_encode($record, JSON_THROW_ON_ERROR);
		try {
			return $nonce.sodium_crypto_secretbox($json, $nonce, $key);
		} finally {
			sodium_memzero($json);
		}
	}

	/**
	 * Authenticate before decoding a stored record.
	 *
	 * @param string $data Authenticated ciphertext
	 * @param string $key Protection key
	 * @return array
	 */
	private static function open(string $data, string $key): array
	{
		$n = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
		if (strlen($key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES || strlen($data) <= $n) {
			throw new \RuntimeException();
		}
		$json = sodium_crypto_secretbox_open(substr($data, $n), substr($data, 0, $n), $key);
		sodium_memzero($key);
		if ($json === false) {
			throw new \RuntimeException();
		}
		try {
			return json_decode($json, true, 12, JSON_THROW_ON_ERROR);
		} finally {
			sodium_memzero($json);
		}
	}

	/**
	 * Identify the configuration shown in an administration form.
	 *
	 * @return string
	 */
	public function revision(): string
	{
		return $this->entity.'-'.substr($this->reference, 0, 32);
	}

	/**
	 * Expose only non-secret certificate metadata.
	 *
	 * @return array
	 */
	public function profiles(): array
	{
		$profiles = array_filter($this->entries, static fn ($name) => !str_starts_with($name, 'smtp:'), ARRAY_FILTER_USE_KEY);
		return array_map(static fn ($entry) => array_diff_key($entry, ['sealed'=>1, 'id'=>1]), $profiles);
	}

	/**
	 * Open only the selected profile and verify its identity.
	 *
	 * @param string $from Normalized sender address
	 * @return array
	 */
	private function unseal(string $from): array
	{
		$entry = $this->entries[$from];
		$key = self::read($this->keyPath($entry['id']), SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
		$record = self::open(base64_decode($entry['sealed'], true), $key);
		sodium_memzero($key);
		if ($record['entity'] !== $this->entity || $record['from'] !== $from) {
			throw new \RuntimeException();
		}
		return $record['keys'];
	}

	/**
	 * Produce a detached signature for the selected mailbox.
	 *
	 * @param string $from Normalized sender address
	 * @param string $body MIME entity
	 * @return string
	 */
	public function sign(string $from, string $body): string
	{
		Policy::authorize($this->entries[$from]);
		return Signature::sign($this->entity, $from, $this->unseal($from), $body);
	}

	/**
	 * Persist a certificate or update its delegation and status.
	 *
	 * @param string $from Normalized sender address
	 * @param array $users Authorized internal user IDs
	 * @param bool $active Enable automatic signing
	 * @param array|null $keys Certificate material
	 * @return void
	 */
	public function save(string $from, array $users, bool $active, ?array $keys): void
	{
		$old = $this->entries[$from] ?? [];
		if (!$active && !empty($old['active']) && in_array($from, Policy::required($this->entity), true)) {
			throw new \DomainException('La signature est obligatoire pour cette adresse.');
		}
		if (($active && !$users) || !filter_var($from, FILTER_VALIDATE_EMAIL)) {
			throw new \DomainException('Une adresse valide et au moins un signataire sont nécessaires pour activer la signature.');
		}
		if (!$keys && !$old) {
			throw new \DomainException('Importez un certificat.');
		}
		if ($active && empty($old['active']) && !$keys) {
			Signature::validate($from, $this->unseal($from));
		}
		$entries = $this->entries;
		$entries[$from] = compact('users', 'active') + $old;
		$this->commit($entries, $keys ? [$from=>$keys] : []);
	}

	/**
	 * Remove an inactive optional certificate.
	 *
	 * @param string $from Normalized sender address
	 * @return void
	 */
	public function remove(string $from): void
	{
		if ($this->smtpSettings('smtp:0:'.$from)) {
			throw new \DomainException('Retirez le compte SMTP partagé avant ce certificat.');
		}
		$entries = $this->entries;
		if (!isset($entries[$from]) || $entries[$from]['active'] || in_array($from, Policy::required($this->entity), true)) {
			throw new \DomainException('Désactivez d’abord la signature. Une adresse obligatoire ne peut pas être retirée.');
		}
		unset($entries[$from]);
		$this->commit($entries);
	}

	/**
	 * Convert the old encrypted format after explicit authorization.
	 *
	 * @return void
	 */
	public function migrate(): void
	{
		if (!$this->legacy || !Policy::allowed('certificates') || !Policy::allowed('delegate') || !Policy::recent()) {
			throw new \DomainException('Migration non autorisée.');
		}
		$entries = $keys = [];
		foreach ($this->load() as $from => $entry) {
			$entries[$from] = ['users'=>$entry['users'], 'active'=>$entry['active']];
			$keys[$from] = $entry['keys'];
		}
		$this->commit($entries, $keys, true);
	}

	/**
	 * Replace protection keys without changing signing identities.
	 *
	 * @return void
	 */
	public function rotate(): void
	{
		if (!Policy::allowed('certificates') || !Policy::recent() || !$this->entries) {
			throw new \DomainException('Rotation non autorisée.');
		}
		$this->commit($this->entries, [], false, true);
	}

	/**
	 * Write a new generation before switching the Dolibarr reference.
	 *
	 * @param array $entries Updated index
	 * @param array $replace Replacement certificates
	 * @param bool $migration Convert a legacy vault
	 * @param bool $rotate Replace all protection keys
	 * @return void
	 */
	private function commit(array $entries, array $replace = [], bool $migration = false, bool $rotate = false): void
	{
		global $db;
		$dir = self::directory($this->entity, true);
		$lock = fopen($dir.'/write.lock', 'c');
		if (!$lock || !flock($lock, LOCK_EX)) {
			throw new \RuntimeException();
		}
		$discard = [];
		try {
			if ($migration !== $this->legacy || dolibarr_get_const($db, self::NAME, $this->entity) !== $this->reference) {
				throw new \DomainException('Configuration modifiée entre-temps. Rechargez la page.');
			}
			$id = bin2hex(random_bytes(16));
			$key = sodium_crypto_secretbox_keygen();
			$ref = $id.':'.bin2hex($key).':3';
			$probe = dolEncrypt($ref);
			if (!str_starts_with($probe, 'dolcrypt:') || dolDecrypt($probe) !== $ref) {
				throw new \DomainException('Le chiffrement des réglages Dolibarr doit être opérationnel.');
			}
			foreach ($entries as $from => $entry) {
				if (!$rotate && !isset($replace[$from])) {
					continue;
				}
				$keys = $rotate ? $this->unseal($from) : $replace[$from];
				if (!isset($entry['smtp'])) {
					$cert = openssl_x509_parse($keys['cert']);
					if (!$cert || !openssl_x509_check_private_key($keys['cert'], $keys['pkey'])) {
						throw new \RuntimeException();
					}
					$entry['issuer'] = (string) ($cert['issuer']['CN'] ?? $cert['issuer']['O'] ?? 'Inconnue');
					$entry['expires'] = $cert['validTo_time_t'];
					$entry['fingerprint'] = openssl_x509_fingerprint($keys['cert'], 'sha256');
				}
				$entry['id'] = bin2hex(random_bytes(16));
				$secret = sodium_crypto_secretbox_keygen();
				$entry['sealed'] = base64_encode(self::seal(['entity'=>$this->entity, 'from'=>$from, 'keys'=>$keys], $secret));
				sodium_memzero($keys[isset($entry['smtp']) ? 'password' : 'pkey']);
				$path = $this->keyPath($entry['id']);
				self::write($path, $secret);
				sodium_memzero($secret);
				$discard[] = $path;
				$entries[$from] = $entry;
			}
			$data = self::seal(['version'=>3, 'entity'=>$this->entity, 'entries'=>$entries], $key);
			sodium_memzero($key);
			if (strlen($data) > 16777216) {
				throw new \DomainException('Capacité des certificats atteinte.');
			}
			$file = $dir.'/'.$id.'.bin';
			self::write($file, $data);
			$discard[] = $file;
			$old = [];
			if ($this->reference !== '') {
				$old[] = $dir.'/'.substr($this->reference, 0, 32).'.bin';
			}
			foreach ($this->entries as $from => $entry) {
				if (($entries[$from]['id'] ?? '') !== $entry['id']) {
					$old[] = $this->keyPath($entry['id']);
				}
			}
			if (dolibarr_set_const($db, self::NAME, $ref, 'chaine', 0, '', $this->entity) !== 1) {
				throw new \RuntimeException();
			}
			$discard = $old;
			$this->entries = $entries;
			$this->reference = $ref;
			$this->legacy = false;
		} finally {
			foreach ($discard as $path) {
				if (is_file($path) && !unlink($path)) {
					dol_syslog('MailInlineSign cleanup failed', LOG_ERR);
				}
			}
			fclose($lock);
		}
	}
}

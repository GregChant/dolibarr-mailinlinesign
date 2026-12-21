<?php
declare(strict_types=1);
namespace MailInlineSign;

/**
 * Handle administrator actions for the current Dolibarr entity.
 */
final class Settings
{
	public array $profiles;
	public array $people;
	public string $mode;
	public bool $images;
	public bool $secure;
	public Vault $vault;
	public array $required;
	public bool $manage;
	public bool $delegate;

	/**
	 * Load native users and the active entity configuration.
	 *
	 * @param int $entity Current entity identifier
	 * @param \Form $form Native form helper
	 */
	public function __construct(private int $entity, \Form $form)
	{
		$this->manage = Policy::allowed('certificates');
		$this->delegate = Policy::allowed('delegate');
		$this->required = Policy::required($entity);
		$this->mode = getDolGlobalString('MAIN_MAIL_SENDMODE_STANDARD');
		if (!$this->mode || $this->mode === 'default') {
			$this->mode = getDolGlobalString('MAIN_MAIL_SENDMODE', 'mail');
		}
		$this->images = !getDolGlobalInt('MAILINLINESIGN_DISABLE_IMAGES');
		$this->secure = isHTTPS();
		$this->vault = new Vault($entity);
		$this->profiles = $this->vault->profiles();
		$legacy = defined('MAILINLINESIGN_PROFILES') ? MAILINLINESIGN_PROFILES : [];
		foreach ($legacy[$entity] ?? [] as $from => $profile) {
			$from = strtolower(trim($from));
			if (isset($this->profiles[$from])) {
				throw new \DomainException('Adresse présente dans les deux configurations. Corrigez le doublon sur le serveur.');
			}
			$this->profiles[$from] = ['users'=>$profile['users'], 'active'=>true, 'legacy'=>true];
		}
		$this->people = $form->select_dolusers([], 'signers', 0, null, 0, '', '', (string) $entity,
			0, 0, '(u.fk_soc:is:NULL)', 0, '', '', 1, 1);
	}

	/**
	 * Generate a stable unique form field for a mailbox.
	 *
	 * @param string $from Normalized sender address
	 * @return string
	 */
	public static function signerField(string $from): string
	{
		return 'signers_'.substr(hash('sha256', $from), 0, 12);
	}

	/**
	 * Report only configuration status, never key locations or sensitive values.
	 *
	 * @return array
	 */
	public function diagnostics(): array
	{
		$checks = [];
		try {
			Trust::ready();
			$checks[] = [true, 'PHP OpenSSL et Sodium disponibles. Aucune commande système requise.'];
		} catch (\DomainException $e) {
			$checks[] = [false, $e->getMessage()];
		}
		try {
			$this->vault->checkStorage();
			$checks[] = [true, defined('MAILINLINESIGN_PROTECTION_DIR') ? 'Dossier privé configuré.' : 'Dossier des clés géré automatiquement hors des documents.'];
			$probe = bin2hex(random_bytes(16));
			$value = dolEncrypt($probe);
			$checks[] = [str_starts_with($value, 'dolcrypt:') && dolDecrypt($value) === $probe, 'Chiffrement des réglages Dolibarr'];
		} catch (\DomainException $e) {
			$checks[] = [false, $e->getMessage()];
		} catch (\Throwable $e) {
			$checks[] = [false, 'Vérifiez le chiffrement et les dossiers privés.'];
		}
		$checks[] = [$this->mode === 'smtps', 'Transport SMTP/SMTPS avec sockets'];
		$checks[] = [$this->secure, 'Administration HTTPS'];
		return $checks;
	}

	/**
	 * Accept only a bounded upload of a public, signed list.
	 *
	 * @param array $file PHP file upload
	 * @return string|null
	 */
	private static function uploadedList(array $file): ?string
	{
		if (!$file || ($file['error'] ?? null) === UPLOAD_ERR_NO_FILE) {
			return null;
		}
		if (($file['error'] ?? null) !== UPLOAD_ERR_OK || !is_uploaded_file($file['tmp_name'])
			|| !preg_match('/\.(crl|der|pem)$/iD', $file['name']) || filesize($file['tmp_name']) > Revocation::MAX_BYTES) {
			throw new \DomainException('Joignez une liste .crl, .der ou .pem de 4 Mo maximum.');
		}
		return file_get_contents($file['tmp_name']);
	}

	/**
	 * Validate and apply one administration request.
	 *
	 * @param string $password PKCS#12 password
	 * @param array $file File or upload information
	 * @param array $revocation Optional CRL upload
	 * @return string
	 */
	public function submit(string $password, array $file, array $revocation = []): string
	{
		global $db, $user;
		if (!$this->secure || empty($user->admin) || !empty($user->socid)
			|| !hash_equals($this->vault->revision(), GETPOST('revision', 'alphanohtml', 2))) {
			throw new \DomainException('Rechargez cette page en HTTPS avant de continuer.');
		}
		$op = GETPOST('operation', 'aZ09', 2);
		$from = strtolower(trim(GETPOST('sender', 'alphanohtml', 2)));
		$entry = $this->profiles[$from] ?? null;
		if ($op === 'test' && $entry && !$this->vault->legacy) {
			Policy::authorize($entry);
			require_once __DIR__.'/TestMail.php';
			TestMail::deliver($from, (string) $user->email);
			return 'Test signé transmis à votre adresse. Vérifiez la coche verte et la signature.';
		}
		if (!Policy::allowed($op === 'delegate' ? 'delegate' : 'certificates')) {
			throw new \DomainException('Droit Dolibarr insuffisant pour cette opération.');
		}
		if ($op === 'images') {
			$disable = GETPOSTINT('disable', 2);
			if (!in_array($disable, [0, 1], true)
				|| dolibarr_set_const($db, 'MAILINLINESIGN_DISABLE_IMAGES', (string) $disable, 'chaine', 0, '', $this->entity) !== 1) {
				throw new \RuntimeException();
			}
			return 'Réglage des images enregistré.';
		}
		if (!Policy::recent()) {
			throw new \DomainException('Déconnectez-vous puis reconnectez-vous à Dolibarr avant cette opération (5 minutes).');
		}
		if ($op === 'migrate' && $this->vault->legacy) {
			$this->vault->migrate();
			Policy::audit('migrated');
			return 'Coffre migré. Vérifiez les droits de signature et testez chaque adresse.';
		}
		if ($this->vault->legacy) {
			throw new \DomainException('Migrez d’abord les certificats existants.');
		}
		if ($op === 'rotate' && GETPOSTINT('confirm', 2) === 1) {
			$this->vault->rotate();
			Policy::audit('rotated');
			return 'Clés de protection renouvelées. Actualisez vos sauvegardes.';
		}
		if (!filter_var($from, FILTER_VALIDATE_EMAIL) || !empty($entry['legacy'])) {
			throw new \DomainException('Indiquez une seule adresse valide gérée depuis cet onglet.');
		}
		if ($op === 'delegate' && $entry) {
			$ids = GETPOST(self::signerField($from), 'array:int', 2);
			$users = array_values(array_unique(array_map('intval', $ids ?: [])));
			if (array_diff($users, array_keys($this->people))
				|| in_array((int) $user->id, array_diff($users, $entry['users']), true)) {
				throw new \DomainException('Choisissez des utilisateurs internes actifs. Seul un autre administrateur peut vous ajouter.');
			}
			if (!$users && $entry['active']) {
				throw new \DomainException('Désactivez la signature avant de retirer le dernier signataire.');
			}
			$this->vault->save($from, $users, $entry['active'], null);
			Policy::audit('delegated', $from, $users);
			return 'Signataires mis à jour. Vérifiez aussi leur droit de signature dans Dolibarr.';
		}
		if ($op === 'delete' && $entry && GETPOSTINT('confirm', 2) === 1) {
			$this->vault->remove($from);
			Policy::audit('deleted', $from);
			return 'Certificat retiré.';
		}
		if ($op === 'toggle' && $entry && GETPOSTINT('confirm', 2) === 1) {
			$activate = !$entry['active'];
			if ($activate && $this->mode !== 'smtps') {
				throw new \DomainException('La signature automatique nécessite SMTP/SMTPS avec sockets.');
			}
			$this->vault->save($from, $entry['users'], $activate, null);
			Policy::audit($activate ? 'activated' : 'disabled', $from);
			return $activate ? 'Signature automatique activée.' : 'Les prochains courriels partiront sans signature.';
		}
		if (!in_array($op, ['create', 'renew'], true) || ($op === 'create') !== ($entry === null)) {
			throw new \DomainException('Vérifiez le profil et confirmez l’opération.');
		}
		if (($file['error'] ?? -1) !== UPLOAD_ERR_OK || !is_uploaded_file($file['tmp_name'])
			|| !preg_match('/\.(p12|pfx)$/iD', $file['name']) || filesize($file['tmp_name']) > 1048576) {
			throw new \DomainException('Choisissez un fichier .p12 ou .pfx de 1 Mo maximum.');
		}
		Trust::ready();
		$this->vault->checkStorage();
		$keys = Signature::import($from, file_get_contents($file['tmp_name']), $password, self::uploadedList($revocation));
		$this->vault->save($from, $entry['users'] ?? [], $entry['active'] ?? false, $keys);
		Policy::audit($entry ? 'renewed' : 'imported', $from);
		return $entry ? 'Certificat renouvelé. Délégations et activation conservées.' : 'Certificat importé. Ajoutez les signataires avant activation.';
	}
}

<?php
require_once DOL_DOCUMENT_ROOT.'/core/modules/DolibarrModules.class.php';

/**
 * Register the module, permissions and hooks.
 */
class modMailinlinesign extends DolibarrModules
{
	/**
	 * Reject conflicting permissions before Dolibarr creates or assigns them.
	 *
	 * @param string $options Native module options
	 * @return int
	 */
	public function init($options = '')
	{
		global $conf;
		$permissions = array_column($this->rights, 4, 0);
		$sql = 'SELECT id, module, perms, subperms FROM '.MAIN_DB_PREFIX.'rights_def';
		$sql .= ' WHERE entity IN (0,'.((int) $conf->entity).') AND id IN ('.implode(',', array_keys($permissions)).')';
		$result = $this->db->query($sql);
		if (!$result) {
			$this->error = 'Impossible de vérifier les autorisations MailInlineSign.';
			return -1;
		}
		while ($row = $this->db->fetch_object($result)) {
			if ($row->module !== $this->rights_class || $row->perms !== $permissions[$row->id] || !empty($row->subperms)) {
				$this->error = 'Le droit '.((int) $row->id).' est déjà utilisé. Activation annulée.';
				return -1;
			}
		}
		return parent::init($options);
	}

	/**
	 * Declare module metadata and native permissions.
	 *
	 * @param DoliDB $db Dolibarr database connection
	 */
	public function __construct($db)
	{
		$this->db = $db;
		$this->numero = 469315; // Experts Conseils Chanton, allocated range 469300-469319.
		$this->rights_class = 'mailinlinesign';
		$this->family = 'technic';
		$this->module_position = '80';
		$this->name = 'Mailinlinesign';
		$this->description = 'Images intégrées, signature S/MIME et comptes SMTP personnels ou partagés';
		$this->version = '0.5.0';
		$this->const_name = 'MAIN_MODULE_MAILINLINESIGN';
		$this->picto = 'email';
		$this->phpmin = [8, 1];
		$this->need_dolibarr_version = [23, 0];
		$this->depends = [];
		$this->requiredby = [];
		$this->conflictwith = [];
		$this->langfiles = [];
		$this->rights = [
			[469315, 'Administrer les certificats S/MIME et les images', '', 0, 'certificates', ''],
			[469316, 'Gérer les délégations de signature S/MIME', '', 0, 'delegate', ''],
			[469317, 'Signer avec un certificat S/MIME autorisé', '', 0, 'sign', ''],
		];
		$this->tabs = [];
		$this->module_parts = ['hooks' => ['mail', 'main']];
		$this->config_page_url = ['setup.php@mailinlinesign'];
	}
}

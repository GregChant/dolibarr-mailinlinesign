<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') {
	exit;
}
define('DOL_DOCUMENT_ROOT', realpath($argv[1]));
define('DOL_URL_ROOT', '/erp');
define('DOL_DATA_ROOT', $argv[2]);
define('MAILINLINESIGN_KEY_DIR', DOL_DATA_ROOT.'/private');
if (!getenv('MIS_SHARED')) {
	define('MAILINLINESIGN_CA_FILE', DOL_DATA_ROOT.'/ca.pem');
	define('MAILINLINESIGN_CRL_FILE', DOL_DATA_ROOT.'/current.pem');
	define('MAILINLINESIGN_PROTECTION_DIR', getenv('MIS_TEST_DIR'));
}
require DOL_DOCUMENT_ROOT.'/version.inc.php';
require DOL_DOCUMENT_ROOT.'/core/class/CMailFile.class.php';
require DOL_DOCUMENT_ROOT.'/core/class/hookmanager.class.php';


/**
 * Implement the Dolibarr dol_syslog contract for CLI tests.
 *
 * @param mixed ...$ignored Fixture ignored
 * @return void
 */
function dol_syslog(...$ignored)
{}

/**
 * Implement the Dolibarr dol_osencode contract for CLI tests.
 *
 * @param mixed $s Fixture s
 * @return string
 */
function dol_osencode($s)
{
	return $s;
}

/**
 * Implement the Dolibarr dolChmod contract for CLI tests.
 *
 * @param mixed $s Fixture s
 * @return void
 */
function dolChmod($s)
{
	chmod($s, 0600);
}

/**
 * Implement the Dolibarr dol_string_unaccent contract for CLI tests.
 *
 * @param mixed $s Fixture s
 * @return string
 */
function dol_string_unaccent($s)
{
	return $s;
}

/**
 * Implement the Dolibarr dol_getprefix contract for CLI tests.
 *
 * @param mixed $mode Fixture mode
 * @return string
 */
function dol_getprefix($mode)
{
	return 'mail.example.test';
}

/**
 * Implement the Dolibarr dol_sanitizeEmail contract for CLI tests.
 *
 * @param mixed $s Fixture s
 * @return string
 */
function dol_sanitizeEmail($s)
{
	return trim($s);
}
require_once DOL_DOCUMENT_ROOT.'/core/lib/security.lib.php';

/**
 * Implement the Dolibarr ascii_check contract for CLI tests.
 *
 * @param mixed $s Fixture s
 * @return bool
 */
function ascii_check($s)
{
	return !preg_match('/[^\x00-\x7F]/', $s);
}

/**
 * Implement the Dolibarr getDolGlobalString contract for CLI tests.
 *
 * @param mixed $key Fixture key
 * @param mixed $default Fixture default
 * @return string
 */
function getDolGlobalString($key, $default = '')
{
	return $GLOBALS['conf']->global->$key ?? $default;
}

/**
 * Implement the Dolibarr getDolGlobalInt contract for CLI tests.
 *
 * @param mixed $key Fixture key
 * @return int
 */
function getDolGlobalInt($key)
{
	return (int) getDolGlobalString($key);
}

/**
 * Implement the Dolibarr isModEnabled contract for CLI tests.
 *
 * @param mixed $name Fixture name
 * @return bool
 */
function isModEnabled($name)
{
	return $name === 'mailinlinesign';
}

/**
 * Implement the Dolibarr dol_include_once contract for CLI tests.
 *
 * @param mixed $path Fixture path
 * @return mixed
 */
function dol_include_once($path)
{
	return include_once dirname(__DIR__, 2).$path;
}

/**
 * Abort the suite if an invariant is broken.
 *
 * @param bool $ok Fixture ok
 * @param string $why Fixture why
 * @return void
 */
function check($ok, $why)
{
	if (!$ok) {
		throw new RuntimeException($why);
	}
}

$dolibarr_main_url_root = 'https://mail.example.test/erp';
$dolibarr_main_data_root = DOL_DATA_ROOT;
$user = new class {
	public $email = 'sender@example.test', $id = 17, $admin = 0, $socid = 0, $statut = 1;
	public $permissions = ['sign', 'certificates', 'delegate'];

	/**
	 * Implement the Dolibarr hasRight contract for CLI tests.
	 *
	 * @param mixed $module Fixture module
	 * @param mixed $right Fixture right
	 * @return bool
	 */
	public function hasRight($module, $right)
	{
		return $module === 'mailinlinesign' && in_array($right, $this->permissions, true);
	}
};
$conf = (object) [
	'global'=>(object) ['MAIN_MAIL_SENDMODE'=>'smtps','MAIN_MAIL_USE_MULTI_PART'=>1,
		'MAIN_MAIL_ADD_INLINE_IMAGES_IF_DATA'=>1],
	'file'=>(object) ['character_set_client'=>'UTF-8'], 'entity'=>1,
	'modules_parts'=>['hooks'=>['mailinlinesign'=>['mail']]],
];
$png = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII=';
$logo = '<img alt="Test" src="data:image/png;base64,'.$png.'">';
file_put_contents(DOL_DATA_ROOT.'/test.pdf', "%PDF-1.4\nTEST\n%%EOF");

/**
 * Build a native message with synthetic data.
 *
 * @param mixed $msg Fixture msg
 * @param int $html Fixture html
 * @param bool $pdf Fixture pdf
 * @param string $sender Fixture sender
 * @return CMailFile
 */
function sample($msg, $html = 1, $pdf = true, $sender = 'sender@example.test')
{
	$mail = new CMailFile('Test', 'to@example.test', $sender, $msg,
		$pdf ? [DOL_DATA_ROOT.'/test.pdf'] : [], $pdf ? ['application/pdf'] : [], $pdf ? ['test.pdf'] : [],
		'cc@example.test', 'hidden@example.test', 0, $html, '', '', '', '', 'standard',
		'reply@example.test', DOL_DATA_ROOT);
	check(!$mail->error && !$mail->errors, $mail->error.' '.implode(' ', $mail->errors));
	return $mail;
}

/**
 * Invoke the real mail hook manager.
 *
 * @param CMailFile $mail Fixture mail
 * @return int
 */
function applyHook($mail)
{
	$hooks = new HookManager(null);
	$hooks->initHooks(['mail']);
	$result = $hooks->executeHooks('sendMail', [], $mail);
	check($hooks->resNbOfHooks === 1, 'hook not called');
	return $result;
}

<?php
declare(strict_types=1);

use MailInlineSign\Settings;
use MailInlineSign\Policy;

define('CSRFCHECK_WITH_TOKEN', 1);
define('REQUIRE_JQUERY_MULTISELECT', 'select2');
// Keep the PKCS#12 password out of request logging and form persistence.
$misPassword = $_POST['mis_password'] ?? '';
unset($_POST['mis_password'], $_REQUEST['mis_password']);
$root = dirname(__DIR__, 3);
if (!is_file($root.'/main.inc.php')) {
	$root = rtrim($_SERVER['DOCUMENT_ROOT'] ?? '', '/');
}
if (!$root || !is_file($root.'/main.inc.php')) {
	exit('Dolibarr bootstrap unavailable');
}
require_once $root.'/main.inc.php';
require_once DOL_DOCUMENT_ROOT.'/core/lib/admin.lib.php';
require_once DOL_DOCUMENT_ROOT.'/core/class/html.form.class.php';
require_once __DIR__.'/../src/Vault.php';
require_once __DIR__.'/../src/Signature.php';
require_once __DIR__.'/../src/Settings.php';

if (empty($user->admin) || !empty($user->socid) || !isModEnabled('mailinlinesign')
	|| !(Policy::allowed('certificates') || Policy::allowed('delegate') || Policy::allowed('sign'))) {
	accessforbidden();
	exit;
}
header('Cache-Control: no-store');
$langs->loadLangs(['admin', 'mails', 'other', 'users']);
$url = dol_buildpath('/mailinlinesign/admin/setup.php', 1);
$misSaved = false;
$post = $_SERVER['REQUEST_METHOD'] === 'POST';
// Dolibarr posts its native login form to the originally requested page.
$target = GETPOST('misedit', 'aZ09', 1);
if (!is_string($target) || !preg_match('/^(?:new|manage|(?:renew|delegate)[a-f0-9]{12})$/D', $target)) {
	$target = '';
}
if ($post && GETPOST('actionlogin', 'aZ09', 2) === 'login') {
	header('Location: '.$url.($target ? '?misedit='.$target.'#mis-'.$target : ''), true, 303);
	exit;
}
if ($post && (!currentToken() || !hash_equals(currentToken(), (string) GETPOST('token', 'alphanohtml', 2)))) {
	accessforbidden();
	exit;
}
try {
	$settings = new Settings((int) $conf->entity, new Form($db));
	if ($post) {
		try {
			$notice = $settings->submit($misPassword, $_FILES['certificate'] ?? [], $_FILES['revocation'] ?? []);
		} catch (Throwable $failure) {
			Policy::audit('refused.settings');
			throw $failure;
		}
		$misSaved = true;
		setEventMessages($notice, null, 'mesgs');
	}
} catch (DomainException $e) {
	setEventMessages($e->getMessage(), null, 'errors');
} catch (Throwable $e) {
	setEventMessages('Opération impossible. Vérifiez le stockage privé, le chiffrement Dolibarr et les extensions OpenSSL et Sodium.', null, 'errors');
}
unset($misPassword);
if ($post) {
	// Keep the correct mailbox in view, including after an invalid upload.
	if (GETPOST('operation', 'aZ09', 2) === 'renew') {
		$from = strtolower(trim((string) GETPOST('sender', 'alphanohtml', 2)));
		$profile = substr(hash('sha256', $from), 0, 12);
		$url .= $misSaved ? '#mis-profile'.$profile : '?misedit=renew'.$profile.'#mis-renew'.$profile;
	}
	header('Location: '.$url, true, 303);
	exit;
}
llxHeader('', $langs->trans('EMailsSetup'));
print load_fiche_titre($langs->trans('EMailsSetup'), '', 'title_setup');
print dol_get_fiche_head(email_admin_prepare_head(), 'mailinlinesign', '', -1);
if (isset($settings)) {
	require __DIR__.'/settings.tpl.php';
}
print dol_get_fiche_end();
llxFooter();
$db->close();

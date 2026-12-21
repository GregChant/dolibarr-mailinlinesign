<?php
declare(strict_types=1);

use MailInlineSign\Policy;
use MailInlineSign\Settings;
use MailInlineSign\SmtpProfile;
use MailInlineSign\SmtpTransport;
use MailInlineSign\Vault;

define('CSRFCHECK_WITH_TOKEN', 1);
$misPassword = $_POST['mis_smtp_password'] ?? '';
unset($_POST['mis_smtp_password'], $_REQUEST['mis_smtp_password']);
$root = dirname(__DIR__, 3);
if (!is_file($root.'/main.inc.php')) {
	$root = rtrim($_SERVER['DOCUMENT_ROOT'] ?? '', '/');
}
if (!$root || !is_file($root.'/main.inc.php')) {
	exit('Dolibarr bootstrap unavailable');
}
require_once $root.'/main.inc.php';
require_once DOL_DOCUMENT_ROOT.'/core/lib/usergroups.lib.php';
require_once DOL_DOCUMENT_ROOT.'/core/lib/admin.lib.php';
require_once DOL_DOCUMENT_ROOT.'/core/class/smtps.class.php';
require_once __DIR__.'/../src/Vault.php';
require_once __DIR__.'/../src/Settings.php';
require_once __DIR__.'/../src/SmtpTransport.php';

header('Cache-Control: no-store');
$langs->loadLangs(['users', 'admin', 'mails']);
$id = GETPOSTINT('id', 1);
$shared = GETPOST('shared', 'aZ09', 1);
$manage = Policy::allowed('certificates');
if (!is_string($shared) || ($shared !== '' && !preg_match('/^[0-9a-f]{64}$/D', $shared))
	|| !isModEnabled('mailinlinesign') || ($shared && ($id || !$manage || !Policy::allowed('delegate')))
	|| (!$shared && ($id < 1 || (!$manage && ($id !== (int) $user->id || !Policy::allowed('sign')))))) {
	accessforbidden();
	exit;
}
$from = '';
if (!$shared) {
	restrictedArea($user, 'user', $id, 'user&user', 'user');
	$object = new User($db);
	if ($object->fetch($id) <= 0 || !empty($object->socid) || (int) $object->status !== 1) {
		accessforbidden();
		exit;
	}
	$from = strtolower(trim((string) $object->email));
}
$base = dol_buildpath('/mailinlinesign/admin/smtp.php', 1);
$query = $shared ? '?shared='.$shared : '?id='.$id;
$url = $base.$query;
$post = $_SERVER['REQUEST_METHOD'] === 'POST';
if ($post && GETPOST('actionlogin', 'aZ09', 2) === 'login') {
	header('Location: '.$url, true, 303);
	exit;
}
if ($post && (!currentToken() || !hash_equals(currentToken(), (string) GETPOST('token', 'alphanohtml', 2)))) {
	accessforbidden();
	exit;
}
$editable = isHTTPS() && Policy::recent();
$ready = false;
try {
	$vault = new Vault((int) $conf->entity);
	if ($shared) {
		foreach ($vault->profiles() as $address => $entry) {
			if (hash_equals(hash('sha256', $address), $shared)) {
				$from = $address;
				break;
			}
		}
		if (!$from) {
			accessforbidden();
			exit;
		}
	}
	$profile = new SmtpProfile($vault, $id, $from);
	$defaults = SmtpProfile::defaults();
	$revision = hash('sha256', json_encode([$vault->revision(), $id, $from, $defaults, getDolGlobalString('MAIN_MAIL_ERRORS_TO')], JSON_THROW_ON_ERROR));
	if ($post) {
		if (!$editable || !hash_equals($revision, (string) GETPOST('revision', 'alphanohtml', 2))) {
			throw new DomainException('Rechargez la page et reconnectez-vous avant de modifier le compte.');
		}
		$operation = GETPOST('operation', 'aZ09', 2);
		if ($operation === 'reset' && GETPOSTINT('confirm', 2) === 1) {
			$profile->remove();
			$message = 'Compte SMTP personnalisé supprimé. Les règles de priorité habituelles sont rétablies.';
		} elseif ($operation === 'save' || $operation === 'test') {
			$options = [
				'copySelf'=>GETPOSTINT('mis_self_copy', 2) === 1,
				'host'=>GETPOST('host', 'alphanohtml', 2),
				'port'=>GETPOSTINT('port', 2),
				'security'=>GETPOST('security', 'aZ09', 2),
			];
			if ($manage) {
				$options['bcc'] = trim(GETPOST('mis_bcc', 'alphanohtml', 2));
				$options['bounceMode'] = GETPOST('mis_bounce_mode', 'aZ09', 2);
				$options['bounce'] = trim(GETPOST('mis_bounce', 'alphanohtml', 2));
			}
			$config = $profile->prepare(GETPOST('mode', 'aZ09', 2), trim(GETPOST('login', 'alphanohtml', 2)), $options, $misPassword);
			if (!SmtpTransport::testConnection($config, $misPassword)) {
				throw new DomainException('Échec de connexion SMTP. Vérifiez le serveur, le chiffrement, les identifiants et l’autorisation de l’adresse de retour. Réglages conservés.');
			}
			$message = 'Connexion SMTP réussie. Aucun message envoyé et aucun réglage modifié.';
			if ($operation === 'save') {
				$profile->save($config, $misPassword);
				$message = 'Connexion SMTP vérifiée et compte enregistré pour '.$from.'.';
			}
		} else {
			throw new DomainException('Confirmez l’opération demandée.');
		}
		setEventMessages($message, null, 'mesgs');
	} elseif ($editable) {
		$current = $profile->current();
		$ready = true;
	}
} catch (Throwable $error) {
	setEventMessages($error instanceof DomainException ? $error->getMessage() : 'Vérifiez les droits, le coffre et la configuration SMTP.', null, 'errors');
}
unset($misPassword);
if ($post) {
	header('Location: '.$url, true, 303);
	exit;
}
$title = $shared ? 'Compte SMTP partagé' : 'Compte SMTP personnel';
llxHeader('', $title);
print load_fiche_titre($title, '', 'title_setup');
print dol_get_fiche_head($shared ? email_admin_prepare_head() : user_prepare_head($object), $shared ? 'mailinlinesign' : 'mailinlinesign_smtp', '', -1);
require __DIR__.'/smtp.tpl.php';
print dol_get_fiche_end();
llxFooter();
$db->close();

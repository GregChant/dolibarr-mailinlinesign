<?php
declare(strict_types=1);

use MailInlineSign\Settings;

require __DIR__.'/settings_fixture.php';

$user->admin = 1;
$_SERVER['HTTPS'] = 'on';
$_SESSION['dol_logindate'] = time() - 301;
$render = static function (string $target = '', string $root = '/erp/custom', int $days = 60, array $signers = []): string {
	global $user, $conf;
	$url = $root.'/mailinlinesign/admin/setup.php';
	$settings = new Settings(1, new Form());
	$settings->profiles['sender@example.test'] = ['users'=>$signers, 'active'=>false, 'expires'=>time() + $days * 86400, 'issuer'=>'Test', 'fingerprint'=>'Test'];
	ob_start();
	require dirname(__DIR__).'/admin/settings.tpl.php';
	return ob_get_clean();
};
$html = $render();
foreach ([30, 7, 0, -1] as $remaining) {
	check(str_contains($render('', '/erp/custom', $remaining), 'Renouveler le certificat · Reconnexion'), 'renewal near expiry');
}
check(str_contains($html, 'method="post" action="/erp/user/logout.php"'), 'native logout');
check(preg_match('~action="/erp/user/logout.php">\\s*<input type="hidden" name="token" value="synthetic">~', $html) === 1, 'logout token');
check(str_contains($html, 'Modifier le certificat · Reconnexion'), 'explicit logout warning');
check(str_contains($html, 'name="urlfrom" value="/custom/mailinlinesign/admin/setup.php?misedit=new"'), 'relative return path');
check(preg_match('/name="urlfrom" value="[^"]+misedit=(renew[a-f0-9]{12})"/', $html, $match) === 1, 'target profile');
check(!str_contains($render($match[1]), 'name="certificate"'), 'query cannot unlock forms');
check(!str_contains($render('', '//foreign.example'), 'logout.php'), 'reject offsite return');
$conf->global->MAIN_LOGOUT_GOTO_URL = '/index.php';
check(str_contains($render(), 'Dolibarr impose une redirection'), 'forced navigation notice');
unset($conf->global->MAIN_LOGOUT_GOTO_URL);
$_SESSION['dol_authmode'] = 'http';
check(!str_contains($render(), 'logout.php'), 'unavailable native logout');
$_SESSION['dol_authmode'] = 'dolibarr';
$user->permissions = ['sign'];
check(!str_contains($render(), 'logout.php'), 'signers only');
$user->permissions = ['delegate'];
check(str_contains($render(), 'misedit=delegate') && !str_contains($render(), 'misedit=renew'), 'delegate only');
$user->permissions = ['certificates', 'delegate'];
$_SESSION['dol_logindate'] = time();
$html = $render($match[1]);
check(!str_contains($html, 'logout.php') && str_contains($html, 'id="mis-'.$match[1].'" open'), 'return to renewal form');
check(str_contains($render($match[1], '/erp/custom', 7), 'Renouveler le certificat</summary>'), 'renewal after login');
check(str_contains($render('new'), 'id="mis-new" open'), 'return to import form');
check(!str_contains($html, 'mis_self_sign'), 'no self-authorization without signing permission');
$user->permissions[] = 'sign';
check(substr_count($render(), 'name="mis_self_sign"') === 2, 'personal import and renewal');
$conf->global->MAIN_MAIL_AUTOCOPY_TO = 'archive@example.test';
$warning = $render(signers: [17]);
check(str_contains($warning, 'required name="mis_copies"') && !str_contains($warning, 'archive@example.test'), 'confirm hidden copies');
unset($conf->global->MAIN_MAIL_AUTOCOPY_TO);
check(!str_contains($render(signers: [17]), 'name="mis_copies"'), 'single recipient preview');
$user->email = 'other@example.test';
check(substr_count($render(), 'name="mis_self_sign"') === 1, 'unrelated renewal');
$conf->global->MAIN_INFO_SOCIETE_MAIL = 'sender@example.test';
check(substr_count($render(), 'name="mis_self_sign"') === 2, 'company import and renewal');
$_SERVER['HTTPS'] = 'off';
$_SESSION['dol_logindate'] = time() - 301;
check(!str_contains($render(), 'logout.php'), 'HTTPS required');
echo DOL_VERSION." native logout and form selection OK\n";

<?php
declare(strict_types=1);
namespace MailInlineSign;

require __DIR__.'/settings_fixture.php';

/**
 * Only treat the synthetic PKCS#12 as an uploaded file during this CLI test.
 *
 * @param string $path Local fixture
 * @return bool
 */
function is_uploaded_file(string $path): bool
{
	return in_array($path, [MAILINLINESIGN_KEY_DIR.'/1/test.p12', MAILINLINESIGN_KEY_DIR.'/1/renewed.p12'], true);
}

/**
 * Provide POST data for a simulated settings submission.
 *
 * @param string $name Field name
 * @param string $type Filter name
 * @param int $method Input source
 * @return mixed
 */
function GETPOST(string $name, string $type, int $method)
{
	check($method === 2, 'POST only');
	return $_POST[$name] ?? '';
}

$user->admin = 1;
$_SERVER['HTTPS'] = 'on';
$_SESSION['dol_logindate'] = time();
$from = 'sender@example.test';
$company = 'second@example.test';
$user->email = 'Sender@Example.test';
$conf->global->MAIN_INFO_SOCIETE_MAIL = ' SECOND@example.test ';
$password = trim(file_get_contents(MAILINLINESIGN_KEY_DIR.'/1/test.pass'));
$file = ['name'=>'test.p12', 'tmp_name'=>MAILINLINESIGN_KEY_DIR.'/1/test.p12', 'error'=>UPLOAD_ERR_OK];
$submit = static function (string $op, string $sender, string $pass, array $fields = []) use (&$file): void {
	$settings = new Settings(1, new \Form());
	$_POST = ['operation'=>$op, 'revision'=>$settings->vault->revision(), 'sender'=>$sender] + $fields;
	$settings->submit($pass, $file);
};
$optIn = ['mis_self_sign'=>'1'];
$submit('create', $from, $password, $optIn);
$profile = (new Vault(1))->profiles()[$from];
check($profile['users'] === [17] && !$profile['active'], 'explicit self-authorization for a personal certificate');
$submit('create', $company, $password);
check((new Vault(1))->profiles()[$company]['users'] === [], 'no automatic grant');
$field = Settings::signerField($company);
rejected(fn() => $submit('delegate', $company, '', [$field=>[17]] + $optIn), 'direct self-delegation');
$submit('delegate', $company, '', [$field=>[18]]);
$revision = (new Vault(1))->revision();
$renew = static fn() => $submit('renew', $company, $password, $optIn);
$conf->global->MAIN_INFO_SOCIETE_MAIL = 'other@example.test';
rejected(fn() => $submit('renew', $company, $password, ['MAIN_INFO_SOCIETE_MAIL'=>$company, 'email'=>$company] + $optIn), 'unrelated sender');
$conf->global->MAIN_INFO_SOCIETE_MAIL = $company;
foreach (['certificates', 'delegate', 'sign'] as $missing) {
	$user->permissions = array_diff(['certificates', 'delegate', 'sign'], [$missing]);
	rejected($renew, 'missing '.$missing);
}
$user->permissions = ['certificates', 'delegate', 'sign'];
$user->admin = 0;
rejected($renew, 'non-administrator');
$user->admin = 1;
$user->socid = 35;
rejected($renew, 'external account');
$user->socid = 0;
$user->statut = 0;
rejected($renew, 'disabled administrator');
$user->statut = 1;
$_SERVER['HTTPS'] = 'off';
rejected($renew, 'insecure connection');
$_SERVER['HTTPS'] = 'on';
$_SESSION['dol_logindate'] = time() - 301;
rejected($renew, 'expired reauthentication');
$_SESSION['dol_logindate'] = time();
rejected(fn() => $submit('renew', $company, 'wrong', $optIn), 'invalid PKCS#12 password');
copy(DOL_DATA_ROOT.'/revoked.pem', MAILINLINESIGN_CRL_FILE);
rejected($renew, 'revoked certificate');
copy(DOL_DATA_ROOT.'/valid.pem', MAILINLINESIGN_CRL_FILE);
check((new Vault(1))->revision() === $revision, 'failed attempts changed the vault');
$renew();
$profile = (new Vault(1))->profiles()[$company];
check($profile['users'] === [18, 17] && !$profile['active'], 'company signing preserves existing delegates');
$vault = new Vault(1);
foreach (['personal'=>$from, 'company'=>$company] as $name => $sender) {
	$body = "Content-Type: text/plain\r\n\r\nSynthetic test\r\n";
	file_put_contents(DOL_DATA_ROOT.'/'.$name.'.eml', $vault->sign($sender, $body));
}
$vault->save($company, $profile['users'], true, null);
$file['tmp_name'] = MAILINLINESIGN_KEY_DIR.'/1/renewed.p12';
rejected(fn() => $submit('renew', $company, 'wrong'), 'failed renewal');
$before = new Vault(1);
check($before->profiles()[$company]['active'], 'active state');
check($before->profiles()[$company]['fingerprint'] === $profile['fingerprint'], 'old certificate retained');
file_put_contents(DOL_DATA_ROOT.'/retained.eml', $before->sign($company, $body));
$submit('renew', $company, $password);
$after = new Vault(1);
$updated = $after->profiles()[$company];
check($updated['active'] && $updated['users'] === [18, 17], 'activation and signers preserved');
check($updated['fingerprint'] !== $profile['fingerprint'] && $updated['expires'] > $profile['expires'], 'new certificate loaded');
file_put_contents(DOL_DATA_ROOT.'/renewed.eml', $after->sign($company, $body));
$user->permissions = ['certificates', 'delegate'];
rejected(fn() => $vault->sign($company, $body), 'removed signing permission');
$journal = file_get_contents(Vault::directory(1, false).'/audit.jsonl');
check(substr_count($journal, 'self_authorized') === 2 && !str_contains($journal, $company), 'audit self-authorization');
echo DOL_VERSION." personal and company self-authorization OK\n";

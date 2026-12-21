<?php
declare(strict_types=1);
use MailInlineSign\Der;
use MailInlineSign\Distribution;
use MailInlineSign\Signature;
use MailInlineSign\Vault;

require __DIR__.'/storage.php';
check(!function_exists('proc_open') && !function_exists('exec'), 'restricted hosting');
check(!defined('MAILINLINESIGN_PROTECTION_DIR') && !defined('MAILINLINESIGN_CRL_FILE')
	&& !defined('MAILINLINESIGN_CA_FILE'), 'automatic configuration');
$from = 'sender@example.test';
$bundle = file_get_contents(MAILINLINESIGN_KEY_DIR.'/1/test.p12');
$password = trim(file_get_contents(MAILINLINESIGN_KEY_DIR.'/1/test.pass'));
$vault = new Vault(1);
$vault->checkStorage();
$dir = Vault::protectionDirectory(false);
check(!file_exists($dir), 'diagnostics must not write');
rejected(fn() => Signature::import($from, $bundle, $password), 'no list available');
foreach (['expired.pem', 'future.pem'] as $file) {
	rejected(fn() => Signature::import($from, $bundle, $password, file_get_contents(DOL_DATA_ROOT.'/'.$file)), 'time validation');
}
$valid = file_get_contents(DOL_DATA_ROOT.'/valid.der');
$corrupt = $valid;
$corrupt[-1] = chr(ord($valid[-1]) ^ 1);
foreach ([$corrupt, $valid.'x', substr($valid, 0, -1), 'untrusted', "\x30\x80", "\x30\x81\x01x", "\x30\x82\x00\x01x"] as $bad) {
	rejected(fn() => Signature::import($from, $bundle, $password, $bad), 'invalid DER or signature');
}
foreach (['ftp://example.org/list', 'http://127.0.0.1/', 'https://user@example.org/list', 'http://localhost/list',
	'https://example.org:80/list', 'http://[::1]/list', "http://example.org/list\n"] as $url) {
	check(Distribution::download($url) === null, 'unsafe URL');
}
rejected(fn() => (new Der("\x17\x0d231331120000Z"))->timestamp(), 'invalid date');
check((new Der("\x18\x0f20510101000000Z"))->timestamp() === 2556144000, 'generalized time');
rejected(fn() => (new Der("\x02\x02\x00\x01"))->serial(), 'overlong serial');
$keys = Signature::import($from, $bundle, $password, $valid);
$vault->save($from, [17], false, $keys);
check(str_starts_with($dir, dirname(DOL_DATA_ROOT).'/.mailinlinesign-keys-')
	&& (fileperms($dir) & 0777) === 0700 && count(glob($dir.'/*.key')) === 1, 'external protection');
$vault->save($from, [17], true, null);
$mail = sample($logo);
check(applyHook($mail) === 0 && str_starts_with($mail->smtps->getBodyContent(), 'Content-Type: multipart/signed'), 'sign on shared host');
file_put_contents(DOL_DATA_ROOT.'/shared.eml', $mail->smtps->getHeader().$mail->smtps->getBodyContent());
$revoked = file_get_contents(DOL_DATA_ROOT.'/revoked.pem');
rejected(fn() => Signature::import($from, $bundle, $password, $revoked), 'revoked list');
check(applyHook(sample($logo)) < 0, 'cache revocation at send');
rejected(fn() => Signature::import($from, $bundle, $password, $valid), 'rollback');
$other = sample($logo, 1, false, 'other@example.test');
check(applyHook($other) === 0 && str_contains($other->smtps->getBodyContent(), 'Content-ID: <'), 'image-only address');
echo DOL_VERSION." shared hosting OK\n";

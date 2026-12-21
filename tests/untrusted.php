<?php
declare(strict_types=1);
use MailInlineSign\Signature;

require __DIR__.'/storage.php';
$bundle = file_get_contents(MAILINLINESIGN_KEY_DIR.'/1/test.p12');
$password = trim(file_get_contents(MAILINLINESIGN_KEY_DIR.'/1/test.pass'));
try {
	Signature::import('sender@example.test', $bundle, $password, file_get_contents(DOL_DATA_ROOT.'/valid.pem'));
	throw new RuntimeException('A root included in a P12 must not become a trust anchor');
} catch (DomainException $e) {
	check(str_contains($e->getMessage(), 'Chaîne S/MIME'), 'unexpected failure '.$e->getMessage());
}
echo DOL_VERSION." untrusted issuer rejected\n";

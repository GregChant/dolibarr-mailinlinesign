<?php
declare(strict_types=1);
use MailInlineSign\Der;
use MailInlineSign\Revocation;

require __DIR__.'/storage.php';

// Exactly 16 MiB of content requires four length octets. No external certificates.
$payload = "\x30\x84\x01\x00\x00\x00\x04\x83\xff\xff\xfb".str_repeat('x', 16777211);
check(strlen($payload) <= Revocation::MAX_BYTES, 'large CRL size');
$outer = Der::document($payload, 'X509 CRL');
check(strlen($outer->read(4)) === 16777211, 'four-octet DER length');
$outer->end();
unset($outer, $payload);
foreach (["\x30\x84\x00\xff\xff\xff", "\x30\x84\x01\x00\x00", "\x30\x84\xff\xff\xff\xff",
	"\x30\x85\x01\x00\x00\x00\x00"] as $bad) {
	rejected(fn() => Der::document($bad, 'X509 CRL'), 'invalid four-octet DER length');
}
$cursor = new Der("\x30\x02\x04\x03\x01\x02\x03");
rejected(fn() => $cursor->sequence()->read(4), 'child reads beyond the parent sequence');
$cursor = new Der("\x30\x01\x04\x00");
rejected(fn() => $cursor->sequence()->read(4), 'child length outside the parent sequence');
$cursor = new Der("\x30\x03\x04\x82\x01\x00".str_repeat('x', 256));
rejected(fn() => $cursor->sequence()->read(4), 'long length outside the parent sequence');
echo DOL_VERSION." large CRL bounds OK\n";

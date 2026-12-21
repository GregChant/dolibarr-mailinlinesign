<?php
require __DIR__.'/fixture.php';
$mail = sample("Offre synthétique<br>".$logo);
if (($argv[3] ?? '') === 'module') {
	check(applyHook($mail) === 0, 'sendMail');
}
$body = $mail->smtps->getBodyContent();
file_put_contents(DOL_DATA_ROOT.'/offer.eml', $mail->smtps->getHeader().$body);
check(preg_match('/^Content-ID: <[^<>\s]+@[^<>\s]+>\r$/mi', $body), 'Content-ID attendu avec domaine et sans espace final');
echo DOL_VERSION." OK\n";

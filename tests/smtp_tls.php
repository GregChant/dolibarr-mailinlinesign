<?php
declare(strict_types=1);

use MailInlineSign\SmtpTransport;

require __DIR__.'/fixture.php';
require_once DOL_DOCUMENT_ROOT.'/core/class/smtps.class.php';
require dirname(__DIR__).'/src/SmtpTransport.php';

$conf->global->MAIN_MAIL_SMTPS_AUTH_TYPE = 'LOGIN';
$password = trim(file_get_contents(MAILINLINESIGN_KEY_DIR.'/1/test.pass'));
$method = new ReflectionMethod(SmtpTransport::class, 'exchange');
$probe = new ReflectionProperty(SmtpTransport::class, 'probe');
$cases = [
	['starttls', 'probe', true],
	['tls', 'send', true],
	['starttls', 'refused', false],
	['starttls', 'no-tls', false],
	['tls', 'wrong-host', false],
	['tls', 'plain-auth', true],
	['tls', 'probe-return', true],
	['tls', 'probe-rejected', false],
	['tls', 'send-return', true],
];
foreach ($cases as [$security, $scenario, $expected]) {
	$conf->global->MAIN_MAIL_SMTPS_AUTH_TYPE = $scenario === 'plain-auth' ? 'PLAIN' : 'LOGIN';
	$envelope = sample('Synthetic', 0, false)->smtps;
	$mail = new SmtpTransport($envelope, $envelope->getBodyContent(), 'smtp:17', 1, 'synthetic');
	$mail->setDebug(true);
	$mail->setPW('unused-global');
	$probe->setValue($mail, str_starts_with($scenario, 'probe'));
	// Inject only the local socket endpoint, after the public DNS/port checks.
	$config = [
		'from'=>'sender@example.test',
		'host'=>$scenario === 'wrong-host' ? 'wrong.example.test' : 'smtp.example.test',
		'port'=>(int) $argv[3], 'security'=>$security, 'login'=>'test@example.test',
	];
	if (in_array($scenario, ['probe-return', 'probe-rejected', 'send-return'], true)) {
		$config += ['bounceMode'=>'custom', 'bounce'=>'bounce@example.test'];
	}
	$result = $method->invoke($mail, $config, $password, 'localhost');
	check($result === $expected, 'TLS exchange '.$scenario);
	check($mail->getPW() === '' && $mail->log === '', 'SMTP password or logs retained');
}
echo DOL_VERSION." verified TLS, STARTTLS, authentication and reverse path probes OK\n";

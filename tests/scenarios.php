<?php
require __DIR__.'/fixture.php';
require dirname(__DIR__).'/core/modules/modMailinlinesign.class.php';
$module = new modMailinlinesign(null);
check($module->module_parts['hooks'] === ['mail', 'main'], 'descriptor');


/**
 * Capture a complete MIME message while checking its envelope.
 *
 * @param CMailFile $mail Fixture mail
 * @param mixed $name Fixture name
 * @return void
 */
function render($mail, $name)
{
	$before = $mail->smtps;
	$before->setOptions(['socket'=>['bindto'=>'0.0.0.0:0']]);
	check(applyHook($mail) === 0 && !$mail->errors, 'hook '.$name);
	$after = $mail->smtps;
	$options = new ReflectionProperty(SMTPs::class, '_options');
	check($options->getValue($before) === $options->getValue($after), 'socket options');
	check($after->get_RCPT_list() === $before->get_RCPT_list(), 'recipients');
	check($after->getFrom() === $before->getFrom(), 'from');
	check($after->getTo() === $before->getTo(), 'to');
	file_put_contents(DOL_DATA_ROOT.'/'.$name.'.eml', $after->getHeader().$after->getBodyContent());
}
foreach (['mail', 'swiftmailer', 'smtps'] as $mode) {
	$conf->global->MAIN_MAIL_SENDMODE = $mode;
	$mail = sample($mode === 'smtps' ? 'Simple' : $logo);
	$before = $mail->message ?? $mail->smtps;
	check(applyHook($mail) === 0 && $before === ($mail->message ?? $mail->smtps), 'unrelated '.$mode);
}
foreach (['emailing', 'passwordreset', 'ticket'] as $context) {
	$mail = sample($logo);
	$mail->sendcontext = $context;
	$before = $mail->smtps;
	check(applyHook($mail) === 0 && $mail->smtps === $before, $context);
}
render(sample('Avant'.$logo.$logo.'Après', 1, false), 'twice');
if (version_compare(DOL_VERSION, '24.0.4', '>=')) {
	render(sample(str_replace(';base64', ';filename=test.png;base64', $logo)), 'paste');
}
$conf->global->MAIN_MAIL_ADD_INLINE_IMAGES_IF_IN_MEDIAS = 1;
mkdir(DOL_DATA_ROOT.'/medias/image', 0700, true);
file_put_contents(DOL_DATA_ROOT.'/medias/image/logo.png', base64_decode($png));
render(sample('Test <img src="/erp/viewimage.php?modulepart=medias&amp;file=image/logo.png">'), 'media');
$conf->global->MAIN_MAIL_ADD_INLINE_IMAGES_IF_IN_MEDIAS = 0;
define('MAILINLINESIGN_PROFILES', [1=>[
	'sender@example.test'=>['profile'=>'test', 'users'=>[17]],
	'wrong@example.test'=>['profile'=>'test', 'users'=>[17]],
	'absent@example.test'=>['profile'=>'absent', 'users'=>[17]],
]]);
render(sample("Signature été\n.\n".$logo), 'signed');
render(sample("Texte été\n.\nFin", 0, false), 'plain');
$conf->global->MAIN_DISABLE_ALL_MAILS = 1;
$blocked = sample($logo);
check(!$blocked->sendfile() && get_class($blocked->smtps) === SMTPs::class, 'disabled globally');
$conf->global->MAIN_DISABLE_ALL_MAILS = 0;
foreach (['wrong','absent'] as $sender) {
	check(applyHook(sample($logo, 1, true, $sender.'@example.test')) < 0, 'reject '.$sender);
}
$user->id = 18;
check(applyHook(sample($logo)) < 0, 'unauthorized sender');
$user->id = 17;
$user->socid = 8;
check(applyHook(sample($logo)) < 0, 'external user');
$user->socid = 0;
$conf->entity = 2;
render(sample('Other'.$logo), 'other');
$conf->entity = 1;
$conf->global->MAIN_MAIL_SENDMODE = 'mail';
check(applyHook(sample($logo)) < 0, 'reject downgrade');
$conf->global->MAIN_MAIL_SENDMODE = 'smtps';
if (!empty($argv[3])) {
	check(gethostbyname('localhost') === '127.0.0.1', 'localhost');
	$conf->global->MAIN_MAIL_SMTP_SERVER = 'localhost';
	$conf->global->MAIN_MAIL_SMTP_PORT = (int) $argv[3];
	$hookmanager = new HookManager(null);
	$mail = sample("SMTP été\n".$logo);
	check($mail->sendfile(), 'sendfile '.$mail->error);
	$mail = sample("SMTP été\n".$logo, 1, true, 'unsigned@example.test');
	check($mail->sendfile(), 'sendfile unsigned '.$mail->error);
}
$mail = sample($logo);
$mail->filename_list[0] = DOL_DATA_ROOT.'/missing.pdf';
check(applyHook($mail) < 0, 'missing attachment');
chmod(MAILINLINESIGN_KEY_DIR.'/1/test.pass', 0644);
check(applyHook(sample($logo)) < 0, 'exposed key material');
chmod(MAILINLINESIGN_KEY_DIR.'/1/test.pass', 0600);
file_put_contents(MAILINLINESIGN_KEY_DIR.'/1/test.pass', 'incorrect');
check(applyHook(sample($logo)) < 0, 'wrong password');
echo DOL_VERSION." scenarios OK\n";

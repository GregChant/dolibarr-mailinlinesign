<?php
declare(strict_types=1);

use MailInlineSign\Settings;
use MailInlineSign\SmtpProfile;
use MailInlineSign\TestMail;
use MailInlineSign\Vault;

require __DIR__.'/settings_fixture.php';
require dirname(__DIR__).'/src/SmtpProfile.php';
require dirname(__DIR__).'/src/TestMail.php';

/**
 * Read the synthetic form fields from POST only.
 *
 * @param string $name Field
 * @param string $filter Native filter
 * @param int $source Request source
 * @return string
 */
function GETPOST(string $name, string $filter, int $source): string
{
	check($source === 2, 'POST only');
	return $_POST[$name] ?? '';
}

$from = $user->email;
$g = $conf->global;
$g->MAIN_MAIL_SMTP_SERVER = 'mail.example.test';
$g->MAIN_MAIL_SMTP_PORT = 587;
$g->MAIN_MAIL_EMAIL_STARTTLS = 1;
$g->MAIN_MAIL_ERRORS_TO = 'errors@example.test';
$user->admin = 1;
$_SERVER['HTTPS'] = 'on';
$_SESSION['dol_logindate'] = time();
$vault = new Vault(1);
$profile = new SmtpProfile($vault, 17, $from);
$password = bin2hex(random_bytes(20));
$native = new CMailFile('Mail', 'client@example.test', $from, $logo, [], [], [], '', '', 0, 1, $g->MAIN_MAIL_ERRORS_TO, '', '', '', 'standard', '', DOL_DATA_ROOT);
check(applyHook($native) === 0 && $native->smtps->getErrorsTo('addr') === '<errors@example.test>', 'preserve explicit Errors-To getter');
check(str_contains($native->smtps->getHeader(), 'Errors-To: <errors@example.test>'), 'preserve explicit header');
$legacy = SmtpProfile::defaults() + ['from'=>$from, 'login'=>$from, 'mode'=>'credentials'];
check(SmtpProfile::effective($legacy) === $legacy, '0.5 accounts keep native reverse path');
$custom = $profile->prepare('credentials', $from, ['bounceMode'=>'custom', 'bounce'=>'custom@example.test'], $password);
check($custom['bounce'] === 'custom@example.test', 'custom reverse path');
$fields = ['bcc'=>'additional@example.test', 'copySelf'=>true, 'bounceMode'=>'inherit'];
$config = $profile->prepare('credentials', $from, $fields, $password);
check($config['bounce'] === $g->MAIN_MAIL_ERRORS_TO, 'inherit configured bounce');
$profile->save($config, $password);
$g->MAIN_MAIL_AUTOCOPY_TO = 'archive@example.test';
$mail = sample('synthetic', 0, false);
check(applyHook($mail) === 0, 'profile copies');
$recipients = $mail->smtps->get_RCPT_list();
sort($recipients);
check($recipients === ['additional@example.test','archive@example.test','cc@example.test','hidden@example.test','sender@example.test','to@example.test'], 'cumulative copies');
check(!str_contains($mail->smtps->getHeader(), 'Bcc:') && !str_contains($mail->smtps->getHeader(), 'additional@example.test'), 'blind copies stay hidden');
check($mail->smtps->getFrom('addr') === '<sender@example.test>', 'visible sender unchanged');
$g->MAIN_MAIL_AUTOCOPY_TO = 'ADDITIONAL@example.test, __USER_EMAIL__';
$mail = sample('duplicates', 0, false);
check(applyHook($mail) === 0 && count($mail->smtps->get_RCPT_list()) === 5, 'no duplicate copy');
$g->MAIN_MAIL_FORCE_SENDTO = 'debug@example.test';
$mail = sample('redirect', 0, false);
check(applyHook($mail) === 0 && $mail->smtps->get_RCPT_list() === ['debug@example.test'], 'respect global redirect');
unset($g->MAIN_MAIL_FORCE_SENDTO, $g->MAIN_MAIL_AUTOCOPY_TO);
$g->MAIN_MAIL_FORCE_NOT_SENDING_TO = 'additional@example.test';
$mail = sample('filtered', 0, false);
check(applyHook($mail) === 0 && !in_array('additional@example.test', $mail->smtps->get_RCPT_list(), true), 'never restore suppressed address');
unset($g->MAIN_MAIL_FORCE_NOT_SENDING_TO);
$g->MAIN_MAIL_ERRORS_TO = 'changed@example.test';
check(applyHook(sample('changed', 0, false)) < 0, 'revalidate new inherited address');
$g->MAIN_MAIL_ERRORS_TO = 'errors@example.test';
foreach (["bad\r\nBcc: x@example.test", 'x@example.test,y@example.test', 'Name <x@example.test>', 'not-mail'] as $bad) {
	rejected(fn() => $profile->prepare('credentials', $from, ['bcc'=>$bad], $password), 'invalid copy');
	rejected(fn() => $profile->prepare('credentials', $from, ['bounceMode'=>'custom', 'bounce'=>$bad], $password), 'invalid bounce');
}
$current = $profile->current();
$url = '/erp/custom/mailinlinesign/admin/smtp.php?id=17';
$shared = false;
$ready = $editable = true;
$defaults = SmtpProfile::defaults();
$revision = 'test';
ob_start();
require dirname(__DIR__).'/admin/smtp.tpl.php';
$html = ob_get_clean();
check(str_contains($html, 'name="mis_bcc" value="additional@example.test"') && str_contains($html, 'value="inherit" selected'), 'admin form');
$user->admin = 0;
ob_start();
require dirname(__DIR__).'/admin/smtp.tpl.php';
$html = ob_get_clean();
check(str_contains($html, 'name="mis_self_copy"') && !str_contains($html, 'additional@example.test')
	&& !str_contains($html, 'mis_bounce') && !str_contains($html, 'errors@example.test'), 'limited personal form');
rejected(fn() => $profile->remove(), 'non-admin removal of protected settings');
rejected(fn() => $profile->prepare('credentials', $from, ['bounceMode'=>'custom', 'bounce'=>'x@example.test'], $password), 'non-admin bounce');
rejected(fn() => $profile->prepare('credentials', $from, ['bcc'=>'x@example.test'], $password), 'non-admin arbitrary copy');
$personal = $profile->prepare('credentials', $from, ['copySelf'=>false], $password);
$profile->save($personal, $password);
check($profile->current()['bcc'] === $fields['bcc'] && $profile->current()['bounce'] === $g->MAIN_MAIL_ERRORS_TO, 'preserve protected settings');
$user->admin = 1;
$profile->remove();
$conf->admin = (object) ['dir_output'=>DOL_DATA_ROOT];
if (!is_dir(DOL_DATA_ROOT.'/temp/cmailfile')) {
	mkdir(DOL_DATA_ROOT.'/temp/cmailfile', 0700, true);
}
$hookmanager = new HookManager(null);
$g->MAIN_MAIL_AUTOCOPY_TO = 'archive@example.test, __USER_EMAIL__';
$g->MAIN_MAIL_SMTP_SERVER = 'localhost';
$g->MAIN_MAIL_SMTP_PORT = (int) ($argv[3] ?? 1);
$g->MAIN_MAIL_EMAIL_STARTTLS = 0;
define('MAILINLINESIGN_PROFILES', [1=>[$from=>['profile'=>'test', 'users'=>[17]]]]);
$approval = TestMail::confirmation($vault, $from, $from);
check($approval !== '', 'warning for extra automatic copies');
rejected(fn() => TestMail::deliver($from, $from), 'missing confirmation');
$g->MAIN_MAIL_AUTOCOPY_TO = 'different@example.test';
rejected(fn() => TestMail::deliver($from, $from, $approval), 'stale consent');
$g->MAIN_MAIL_AUTOCOPY_TO = 'archive@example.test, __USER_EMAIL__';
$g->MAIN_MAIL_FORCE_SENDTO = 'redirect@example.test';
rejected(fn() => TestMail::deliver($from, $from, $approval), 'redirected test');
unset($g->MAIN_MAIL_FORCE_SENDTO);
$g->MAIN_MAIL_FORCE_NOT_SENDING_TO = 'archive@example.test';
$g->MAIN_MAIL_FORCE_NOT_SENDING_TO_REPLACE = 'other@example.test';
rejected(fn() => TestMail::deliver($from, $from, $approval), 'replaced copy');
unset($g->MAIN_MAIL_FORCE_NOT_SENDING_TO, $g->MAIN_MAIL_FORCE_NOT_SENDING_TO_REPLACE);
if (!empty($argv[3])) {
	$settings = new Settings(1, new Form());
	$_POST = ['operation'=>'test', 'sender'=>$from, 'revision'=>$vault->revision(), 'mis_copies'=>$approval];
	check(str_contains($settings->submit('', []), 'Test signé transmis'), 'confirmed settings POST');
	$g->MAIN_MAIL_AUTOCOPY_TO = '__USER_EMAIL__';
	check(TestMail::confirmation($vault, $from, $from) === '', 'no duplicate self confirmation');
	TestMail::deliver($from, $from);
}
echo DOL_VERSION." Bcc and return addresses OK\n";

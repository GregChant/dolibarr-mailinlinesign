<?php
declare(strict_types=1);
use MailInlineSign\Policy;
use MailInlineSign\SmtpProfile;

require_once DOL_DOCUMENT_ROOT.'/core/class/commonhookactions.class.php';
require_once __DIR__.'/../src/Signature.php';
require_once __DIR__.'/../src/Vault.php';
require_once __DIR__.'/../src/SmtpProfile.php';

/**
 * Integrate with Dolibarr mail and administration hooks.
 */
class ActionsMailinlinesign extends CommonHookActions
{
	public $priority = 90;

	/**
	 * Append the settings tab once for an authorized administrator.
	 *
	 * @param array $parameters Hook context
	 * @param object $object Current Dolibarr object
	 * @param string $action Native action
	 * @param HookManager $hookmanager Dolibarr hook manager
	 * @return int
	 */
	public function completeTabsHead($parameters, &$object, &$action, $hookmanager): int
	{
		global $user;
		if (!isset($parameters['head']) || !is_array($parameters['head'])) {
			return 0;
		}
		// 23.0.x passes the head by reference without the type parameter.
		$userTabs = isset($parameters['type']) ? $parameters['type'] === 'user'
			: (($parameters['head'][0][2] ?? '') === 'user' && str_starts_with($parameters['head'][0][0], DOL_URL_ROOT.'/user/card.php'));
		if ($userTabs && !empty($object->id) && empty($object->socid)
			&& (Policy::allowed('certificates') || ((int) $user->id === (int) $object->id && Policy::allowed('sign')))
			&& !in_array('mailinlinesign_smtp', array_column($parameters['head'], 2), true)) {
			$parameters['head'][] = [
				dol_buildpath('/mailinlinesign/admin/smtp.php', 1).'?id='.(int) $object->id,
				'Compte SMTP',
				'mailinlinesign_smtp',
			];
		}
		$mailTabs = isset($parameters['type'])
			? $parameters['type'] === 'email_admin'
			: in_array(DOL_URL_ROOT.'/admin/mails.php', array_column($parameters['head'], 0), true);
		if ($mailTabs && !empty($user->admin) && (Policy::allowed('certificates') || Policy::allowed('delegate') || Policy::allowed('sign'))
			&& !in_array('mailinlinesign', array_column($parameters['head'], 2), true)) {
			$parameters['head'][] = [
				dol_buildpath('/mailinlinesign/admin/setup.php', 1),
				'Images et signatures S/MIME',
				'mailinlinesign',
			];
		}
		return 0;
	}

	/**
	 * Prepare the MIME body before native delivery or reject the send.
	 *
	 * @param array $parameters Hook context
	 * @param object $object Current Dolibarr object
	 * @param string $action Native action
	 * @param HookManager $hookmanager Dolibarr hook manager
	 * @return int
	 */
	public function sendMail($parameters, &$object, &$action, $hookmanager): int
	{
		global $conf, $user;
		if (!$object instanceof CMailFile || !in_array($object->sendcontext, ['standard', ''], true)) {
			return 0;
		}

		try {
			$entity = (int) $conf->entity;
			$profiles = defined('MAILINLINESIGN_PROFILES') ? MAILINLINESIGN_PROFILES : [];
			if ($entity < 1 || !is_array($profiles)) {
				throw new RuntimeException();
			}
			$vault = new MailInlineSign\Vault($entity);
			if ($vault->legacy) {
				return $this->reject($object, 'Migrez le coffre S/MIME depuis la configuration des e-mails.');
			}
			$required = Policy::required($entity);
			$accounts = $vault->profiles();
			foreach ($profiles[$entity] ?? [] as $address => $account) {
				$key = strtolower(trim($address));
				if (!filter_var($key, FILTER_VALIDATE_EMAIL) || isset($accounts[$key]) || !is_array($account)) {
					throw new RuntimeException();
				}
				if (empty($account['profile']) || empty($account['users']) || !is_array($account['users'])) {
					throw new RuntimeException();
				}
				$accounts[$key] = ['profile'=>$account['profile'], 'users'=>$account['users'], 'active'=>true];
			}
			$from = strtolower(CMailFile::getValidAddress($object->addr_from, 2));
			if (($accounts || $required || $vault->hasEntries()) && !filter_var($from, FILTER_VALIDATE_EMAIL)) {
				throw new RuntimeException();
			}
			$test = $object instanceof MailInlineSign\TestMail;
			if ($test && !isset($accounts[$from])) {
				throw new RuntimeException();
			}
			$sign = isset($accounts[$from]) && ($test || ($accounts[$from]['active'] ?? true));
			if (in_array($from, $required, true) && !$sign) {
				return $this->reject($object, 'Signature obligatoire. Activez le certificat de cette adresse.');
			}
			if ($sign) {
				Policy::authorize($accounts[$from]);
			}
			$smtpKey = SmtpProfile::selected($vault, $from);
			if ($object->sendmode !== 'smtps') {
				if ($sign || $smtpKey) {
					return $this->reject($object, 'Ce profil nécessite le transport SMTP/SMTPS avec sockets.');
				}
				return 0;
			}
			$repair = $object->images_encoded && !getDolGlobalInt('MAILINLINESIGN_DISABLE_IMAGES');
			if (!$sign && !$repair && !$smtpKey) {
				return 0;
			}
			require_once __DIR__.'/../src/SocketMessage.php';
			require_once __DIR__.'/../src/Content.php';
			if (get_class($object->smtps) !== SMTPs::class || $object->error || $object->errors) {
				throw new RuntimeException();
			}
			if ($sign || $smtpKey) {
				$sender = strtolower(trim($object->smtps->getFrom('addr'), '<>'));
				if ($sender !== $from || empty($user->id) || !empty($user->socid)) {
					throw new RuntimeException();
				}
			}
			if ($smtpKey) {
				MailInlineSign\Routing::append($object, $vault->smtpSettings($smtpKey));
			}
			if ($test) {
				$object->verifyRecipients();
			}
			if ($sign) {
				$body = MailInlineSign\Content::forSignature($object);
				$body = isset($accounts[$from]['profile'])
					? MailInlineSign\Signature::sign($entity, $from, $accounts[$from]['profile'], $body)
					: $vault->sign($from, $body);
				Policy::audit($test ? 'signed.test' : 'signed', $from);
			} else {
				$body = $repair ? MailInlineSign\Content::repair($object) : $object->smtps->getBodyContent();
			}
			if ($smtpKey) {
				require_once __DIR__.'/../src/SmtpTransport.php';
				$object->smtps = new MailInlineSign\SmtpTransport($object->smtps, $body, $smtpKey, $entity, $vault->revision());
			} else {
				$object->smtps = new MailInlineSign\SocketMessage($object->smtps, $body);
			}
			return 0; // Dolibarr retains its recipient checks, delivery and after-hooks.
		} catch (Throwable $failure) {
			return $this->reject($object, 'Envoi bloqué. Vérifier les pièces jointes et les réglages SMTP et S/MIME dans MailInlineSign.');
		}
	}

	/**
	 * Record a refusal and stop the native transport.
	 *
	 * @param CMailFile $mail Outgoing message
	 * @param string $reason Public error message
	 * @return int
	 */
	private function reject(CMailFile $mail, string $reason): int
	{
		try {
			Policy::audit('refused.send', strtolower(CMailFile::getValidAddress($mail->addr_from, 2)));
		} catch (Throwable $failure) {
			dol_syslog('MailInlineSign audit unavailable', LOG_ERR);
		}
		$this->error = $reason;
		$mail->errors[] = $reason;
		return -1;
	}
}

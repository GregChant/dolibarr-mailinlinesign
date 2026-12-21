<?php
declare(strict_types=1);
namespace MailInlineSign;
require_once __DIR__.'/Routing.php';
require_once DOL_DOCUMENT_ROOT.'/core/class/CMailFile.class.php';

/**
 * Send a signed preview to the administrator with confirmed automatic copies.
 */
final class TestMail extends \CMailFile
{
	private array $expected = [];
	private string $recipient = '';

	/**
	 * Bind the confirmation to the configured copies without exposing their addresses.
	 *
	 * @param Vault $vault Current entity
	 * @param string $from Profile sender
	 * @param string $to Administrator
	 * @return string
	 */
	public static function confirmation(Vault $vault, string $from, string $to): string
	{
		$expected = self::recipients($vault, $from, $to);
		return count($expected) > 1 ? hash('sha256', json_encode([$vault->revision(), $from, $to, $expected], JSON_THROW_ON_ERROR)) : '';
	}

	/**
	 * Allow only the administrator and automatic copies configured on the server.
	 *
	 * @param Vault $vault Current entity
	 * @param string $from Sender
	 * @param string $to Administrator
	 * @return string[]
	 */
	private static function recipients(Vault $vault, string $from, string $to): array
	{
		global $user;
		$settings = $vault->smtpSettings('smtp:0:'.$from) ?? $vault->smtpSettings('smtp:'.(int) $user->id);
		$addresses = [$to];
		foreach (explode(',', getDolGlobalString('MAIN_MAIL_AUTOCOPY_TO')) as $copy) {
			$copy = trim($copy);
			if ($copy !== '' && $copy !== '__USER_EMAIL__') {
				$addresses[] = Routing::address((string) array_key_first(self::getArrayAddress($copy)));
			}
		}
		if (($settings['from'] ?? '') === $from) {
			array_push($addresses, ...Routing::copies($settings));
		}
		$addresses = array_unique(array_map('strtolower', $addresses));
		sort($addresses);
		return $addresses;
	}

	/**
	 * Verify the effective addresses after native filtering and the account hook.
	 *
	 * @return void
	 */
	public function verifyRecipients(): void
	{
		$actual = array_map('strtolower', $this->smtps->get_RCPT_list());
		sort($actual);
		if (!$this->recipient || strcasecmp((string) $this->smtps->getTo(), $this->recipient) !== 0
			|| $this->smtps->getCC() || $actual !== $this->expected) {
			throw new \DomainException('Test annulé. Vérifiez les redirections et les copies automatiques de Dolibarr.');
		}
	}

	/**
	 * Send a preview after checking the final recipients.
	 *
	 * @param string $from Normalized sender address
	 * @param string $to Preview recipient
	 * @param string $confirmation Confirmation of the displayed copy warning
	 * @return void
	 */
	public static function deliver(string $from, string $to, string $confirmation = ''): void
	{
		global $hookmanager, $conf, $user;
		if (empty($user->admin) || $to !== $user->email || !filter_var($to, FILTER_VALIDATE_EMAIL)) {
			throw new \DomainException('Renseignez votre adresse e-mail dans votre fiche utilisateur.');
		}
		if (getDolGlobalString('MAIN_MAIL_FORCE_SENDTO')) {
			throw new \DomainException('Test annulé. Dolibarr impose une adresse de destination (MAIN_MAIL_FORCE_SENDTO).');
		}
		$vault = new Vault((int) $conf->entity);
		$expected = self::recipients($vault, $from, $to);
		if (!hash_equals(self::confirmation($vault, $from, $to), $confirmation)) {
			throw new \DomainException('Rechargez la page et confirmez les copies cachées automatiques avant le test.');
		}
		$blocked = array_map('strtolower', array_map('trim', explode(',', getDolGlobalString('MAIN_MAIL_FORCE_NOT_SENDING_TO'))));
		if (array_intersect($expected, $blocked)) {
			throw new \DomainException('Test annulé. Dolibarr bloque ou remplace une adresse (MAIN_MAIL_FORCE_NOT_SENDING_TO).');
		}
		$hookmanager->initHooks(['mail']);
		if (empty($hookmanager->hooks['mail']['mailinlinesign'])) {
			throw new \DomainException('Réactivez le module pour charger son hook d’envoi.');
		}
		$png = 'iVBORw0KGgoAAAANSUhEUgAAADAAAAAwCAIAAADYYG7QAAAACXBIWXMAAA7EAAAOxAGVKw4bAAABVklEQVRYhdXZwRWCMAwGYOA5hXO5DWe3YS7WwEN9Wto0TUL+WHNUSL6XFgplPo5jGiluV06+Px+tv/Z1s+WcDR1iHHVoZTqQipKHnCUFmSl5SFh9kAslD5618Ce7a7o5ORBC083cBOE0fH4ahNYwVQhQjKZVqwRFasiKnassPk6g+PbUdYfr0PdOjW5PcYOuy6UDgjrU1Xxi6R4Rpkm/wzsk700KLEirmdKkBo2XQTPhOmTTTBKQ4XHdrBGB6gI4jRRUlwFpFKC6GCh0k5o3XW+PCFTkbZlcNCKQxOSleYMkk4MxOWr2dVPMIdLkqEmhm9T82LksQQuZWm5y1Ngf0OrajsvzabPBsPHjRfkMkX21Bz20lNsxP3kTymfwcK9BJShmBWUqEh2KNNW16CGLMZFVmnMIbWrl5yY1zsRk7lxlCBOf8w/3qfMYaCc/j4G+dRSB+Br0AkbHyxXd49DgAAAAAElFTkSuQmCC';
		$html = '<p><img alt="Image de test" src="data:image/png;base64,'.$png.'"></p><p>Vous devriez voir une coche verte. Vérifiez aussi la signature S/MIME dans votre messagerie.</p>';
		$mail = new self('Dolibarr · Test de signature S/MIME', $to, $from, $html, [], [], [], '', '', 0, 1);
		if ($mail->sendmode !== 'smtps' || empty($mail->images_encoded) || $mail->error || $mail->errors) {
			throw new \DomainException('Vérifiez le mode SMTP/SMTPS avec sockets et la conversion des images collées.');
		}
		$mail->recipient = $to;
		$mail->expected = $expected;
		if (!$mail->sendfile() || !($mail->smtps instanceof SocketMessage)) {
			throw new \DomainException('Échec du test. Vérifiez le certificat, les autorisations et le transport SMTP.');
		}
	}
}

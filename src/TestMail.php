<?php
declare(strict_types=1);
namespace MailInlineSign;
require_once DOL_DOCUMENT_ROOT.'/core/class/CMailFile.class.php';

/**
 * Send a signed preview only to the current administrator.
 */
final class TestMail extends \CMailFile
{
	/**
	 * Send a preview after checking the final recipients.
	 *
	 * @param string $from Normalized sender address
	 * @param string $to Preview recipient
	 * @return void
	 */
	public static function deliver(string $from, string $to): void
	{
		global $hookmanager;
		if (!filter_var($to, FILTER_VALIDATE_EMAIL)) {
			throw new \DomainException('Renseignez votre adresse e-mail dans votre fiche utilisateur.');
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
		if (array_map('strtolower', $mail->smtps->get_RCPT_list()) !== [strtolower($to)]) {
			throw new \DomainException('Test annulé. Un réglage Dolibarr modifie les destinataires.');
		}
		if (!$mail->sendfile() || !($mail->smtps instanceof SocketMessage)) {
			throw new \DomainException('Échec du test. Vérifiez le certificat, les autorisations et le transport SMTP.');
		}
	}
}

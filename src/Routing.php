<?php
declare(strict_types=1);
namespace MailInlineSign;

/**
 * Additional account copies and the SMTP reverse path. Never change the visible From.
 */
final class Routing
{
	/**
	 * Restrict SMTP commands and copies to one plain mailbox.
	 *
	 * @param string $value Bare email address
	 * @return string
	 */
	public static function address(string $value): string
	{
		if (!filter_var($value, FILTER_VALIDATE_EMAIL) || preg_match('/[\x00-\x20\x7f<>,"]/', $value)) {
			throw new \DomainException('Saisissez une seule adresse e-mail valide, sans nom ni chevrons.');
		}
		return $value;
	}

	/**
	 * Pin inherited return addresses to the value tested with the relay.
	 *
	 * @param string $mode Sender, inherited or custom
	 * @param string $from Visible sender
	 * @param string $custom Administrator-selected return address
	 * @return string
	 */
	private static function reversePath(string $mode, string $from, string $custom): string
	{
		return match ($mode) {
			'sender' => $from,
			'inherit' => self::address(trim(getDolGlobalString('MAIN_MAIL_ERRORS_TO')) ?: $from),
			'custom' => self::address($custom),
			default => throw new \DomainException('Choisissez le mode de retour des erreurs.'),
		};
	}

	/**
	 * Only administrators may select third-party recipients or change return routing.
	 *
	 * @param array $input Account form
	 * @param array $saved Previous settings
	 * @param string $from Account address
	 * @return array
	 */
	public static function prepare(array $input, array $saved, string $from): array
	{
		$admin = Policy::allowed('certificates');
		$mode = $saved['bounceMode'] ?? 'sender';
		$custom = $saved['bounce'] ?? $from;
		$copy = $saved['bcc'] ?? '';
		if (!$admin) {
			if (($input['bounceMode'] ?? $mode) !== $mode || ($input['bcc'] ?? $copy) !== $copy
				|| ($input['bounce'] ?? $custom) !== $custom || (($saved['from'] ?? $from) !== $from && ($copy || $mode !== 'sender'))) {
				throw new \DomainException('Seul un administrateur peut modifier les adresses de copie et de retour.');
			}
		} else {
			$mode = $input['bounceMode'] ?? $mode;
			$copy = $input['bcc'] ?? $copy;
			$custom = $input['bounce'] ?? $custom;
		}
		$bounce = self::reversePath($mode, $from, $custom);
		if (!$admin && $mode === 'inherit' && $custom !== $bounce) {
			throw new \DomainException('Demandez à un administrateur de vérifier la nouvelle adresse de retour.');
		}
		return [
			'copySelf'=>!empty($input['copySelf']), 'bcc'=>$copy === '' ? '' : self::address($copy),
			'bounceMode'=>$mode, 'bounce'=>$bounce,
		];
	}

	/**
	 * Resolve the effective reverse path again before delivery.
	 *
	 * @param array $settings Saved account
	 * @return string
	 */
	public static function bounce(array $settings): string
	{
		$from = $settings['from'];
		$address = self::reversePath($settings['bounceMode'] ?? 'sender', $from, $settings['bounce'] ?? '');
		if ($address !== ($settings['bounce'] ?? $from)) {
			throw new \DomainException('L’adresse de retour Dolibarr a changé. Testez et enregistrez de nouveau le compte SMTP.');
		}
		return self::address($address);
	}

	/**
	 * Resolve copies for the selected account, including a delegated sender.
	 *
	 * @param array $settings Selected account
	 * @return string[]
	 */
	public static function copies(array $settings): array
	{
		global $user;
		$extra = [];
		if (!empty($settings['bcc'])) {
			$extra[] = self::address($settings['bcc']);
		}
		if (!empty($settings['copySelf'])) {
			$extra[] = self::address(trim((string) $user->email));
		}
		return $extra;
	}

	/**
	 * Preserve the native recipient list, filters and recipient count checks.
	 *
	 * @param \CMailFile $mail Prepared standard mail
	 * @param array $settings Selected account
	 * @return void
	 */
	public static function append(\CMailFile $mail, array $settings): void
	{
		if (getDolGlobalString('MAIN_MAIL_FORCE_SENDTO') || !$mail->addr_to) {
			return;
		}
		$blocked = array_map('trim', explode(',', getDolGlobalString('MAIN_MAIL_FORCE_NOT_SENDING_TO')));
		$seen = array_map('strtolower', array_merge($blocked, $mail->smtps->get_RCPT_list()));
		foreach (self::copies($settings) as $address) {
			if (!in_array(strtolower($address), $seen, true)) {
				$mail->smtps->setBCC($address);
				$mail->addr_bcc .= ($mail->addr_bcc ? ', ' : '').$address;
				$seen[] = strtolower($address);
			}
		}
	}
}

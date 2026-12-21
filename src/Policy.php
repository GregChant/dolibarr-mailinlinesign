<?php
declare(strict_types=1);
namespace MailInlineSign;

/**
 * Check native rights, mandatory senders and audit events.
 */
final class Policy
{
	/**
	 * Check native permissions for an active internal account.
	 *
	 * @param string $right Permission name
	 * @return bool
	 */
	public static function allowed(string $right): bool
	{
		global $user;
		return !empty($user->id) && empty($user->socid) && (int) ($user->status ?? $user->statut ?? 0) === 1
			&& ($right === 'sign' || !empty($user->admin))
			&& $user->hasRight('mailinlinesign', $right);
	}

	/**
	 * Require a recent native login for sensitive changes.
	 *
	 * @return bool
	 */
	public static function recent(): bool
	{
		$age = time() - (int) ($_SESSION['dol_logindate'] ?? 0);
		return $age >= 0 && $age <= 300;
	}

	/**
	 * Check both the signing permission and the mailbox delegation.
	 *
	 * @param array $account Mailbox profile
	 * @return void
	 */
	public static function authorize(array $account): void
	{
		global $user;
		if (!self::allowed('sign') || !in_array((int) $user->id, $account['users'], true)) {
			throw new \DomainException('Signature S/MIME non autorisée pour cet utilisateur.');
		}
	}

	/**
	 * Read mandatory addresses independently of the encrypted vault.
	 *
	 * @param int $entity Current entity identifier
	 * @return array
	 */
	public static function required(int $entity): array
	{
		$policy = defined('MAILINLINESIGN_REQUIRED') ? MAILINLINESIGN_REQUIRED : [];
		if (!is_array($policy) || (array_key_exists($entity, $policy) && !is_array($policy[$entity]))) {
			throw new \RuntimeException();
		}
		$out = [];
		foreach ($policy[$entity] ?? [] as $sender) {
			if (!is_string($sender) || !filter_var($sender, FILTER_VALIDATE_EMAIL)) {
				throw new \RuntimeException();
			}
			$out[] = strtolower($sender);
		}
		return $out;
	}

	/**
	 * Return the nearest expiry threshold in days.
	 *
	 * @param int $expiry Expiration timestamp
	 * @return int|null
	 */
	public static function deadline(int $expiry): ?int
	{
		foreach ([0, 7, 15, 30] as $days) {
			if ($expiry <= time() + $days * 86400) {
				return $days;
			}
		}
		return null;
	}

	/**
	 * Record a minimal event without message or certificate contents.
	 *
	 * @param string $event Event name
	 * @param string $sender Sender for event correlation
	 * @param array $ids Affected user identifiers
	 * @return void
	 */
	public static function audit(string $event, string $sender = '', array $ids = []): void
	{
		global $user, $conf;
		$record = [
			'utc'=>gmdate('c'), 'entity'=>(int) $conf->entity, 'actor'=>(int) ($user->id ?? 0),
			'event'=>$event, 'profile'=>$sender === '' ? '' : substr(hash('sha256', $sender), 0, 24),
			'signers'=>array_values(array_map('intval', $ids)),
		];
		$message = json_encode($record, JSON_THROW_ON_ERROR);
		$failed = str_starts_with($event, 'refused');
		dol_syslog('MailInlineSign '.$message, $failed ? LOG_WARNING : LOG_INFO);
		$dir = Vault::directory((int) $conf->entity, true);
		$file = $dir.'/audit.jsonl';
		if (is_link($file) || (file_exists($file) && !is_file($file))) {
			throw new \RuntimeException();
		}
		if (file_put_contents($file, $message."\n", FILE_APPEND | LOCK_EX) !== strlen($message) + 1
			|| !chmod($file, 0600)) {
			throw new \RuntimeException();
		}
		if ($event === 'refused.send') {
			file_put_contents($dir.'/last-refusal', gmdate('c'), LOCK_EX);
		}
	}

	/**
	 * Read the timestamp of the last blocked message.
	 *
	 * @param int $entity Current entity identifier
	 * @return int
	 */
	public static function refusal(int $entity): int
	{
		$path = DOL_DATA_ROOT.'/.mailinlinesign-'.$entity.'/last-refusal';
		return is_file($path) ? (int) filemtime($path) : 0;
	}
}

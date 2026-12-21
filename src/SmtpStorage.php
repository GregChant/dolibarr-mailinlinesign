<?php
declare(strict_types=1);
namespace MailInlineSign;

/**
 * SMTP records in the entity vault, with one protection key per account.
 */
trait SmtpStorage
{
	/**
	 * Check whether there are keys to rotate, even without certificates.
	 *
	 * @return bool
	 */
	public function hasEntries(): bool
	{
		return !empty($this->entries);
	}

	/**
	 * Read SMTP metadata separately from certificate profiles.
	 *
	 * @param string $key Account identifier
	 * @return array|null
	 */
	public function smtpSettings(string $key): ?array
	{
		return $this->entries[$key]['smtp'] ?? null;
	}

	/**
	 * Open one previously selected SMTP secret.
	 *
	 * @param string $key Account identifier
	 * @return string
	 */
	public function smtpPassword(string $key): string
	{
		if (!$this->smtpSettings($key)) {
			throw new \RuntimeException();
		}
		return $this->unseal($key)['password'];
	}

	/**
	 * Store or remove one SMTP account using the same atomic index as certificates.
	 *
	 * @param string $key Account identifier
	 * @param array|null $settings Non-secret settings
	 * @param string $password New secret
	 * @return void
	 */
	public function updateSmtp(string $key, ?array $settings, string $password): void
	{
		if (!str_starts_with($key, 'smtp:') || $this->legacy || !Policy::recent()) {
			throw new \RuntimeException();
		}
		$entries = $this->entries;
		if ($settings === null) {
			unset($entries[$key]);
			$this->commit($entries);
			return;
		}
		$entries[$key] = ['smtp'=>$settings];
		$this->commit($entries, [$key=>['password'=>$password]]);
	}
}

<?php
declare(strict_types=1);
namespace MailInlineSign;

require_once __DIR__.'/Distribution.php';

/**
 * Validate complete, direct issuer CRLs using PHP OpenSSL and ASN.1 schemas.
 */
final class Revocation
{
	public const MAX_BYTES = 33554432;

	/**
	 * Revalidate a signed local list at every use. Never cache a positive mail decision.
	 *
	 * @param string $issuerName Trusted leaf issuer name
	 * @param string $serial Leaf serial number
	 * @param \OpenSSLAsymmetricKey $issuer Public key of its issuer
	 * @param array $urls Direct distribution points
	 * @param string|null $upload Administrator-supplied list
	 * @return void
	 */
	public static function check(string $issuerName, string $serial, \OpenSSLAsymmetricKey $issuer, array $urls, ?string $upload): void
	{
		global $conf;
		if (defined('MAILINLINESIGN_CRL_FILE')) {
			if ($upload !== null) {
				throw new \DomainException('Les révocations sont gérées sur le serveur.');
			}
			$files = file_get_contents(MAILINLINESIGN_CRL_FILE);
			$matches = [[]];
			if (!str_starts_with($files, "\x30")) {
				preg_match_all('/-----BEGIN X509 CRL-----.*?-----END X509 CRL-----/s', $files, $matches);
			}
			$latest = null;
			foreach ($matches[0] ?: [$files] as $bytes) {
				$list = self::verified($bytes, $issuerName, $serial, $issuer);
				if ($list && (!$latest || $list['issued'] > $latest['issued'] || ($list['issued'] === $latest['issued'] && $list['revoked']))) {
					$latest = $list;
				}
			}
			if ($latest) {
				self::authorize($latest);
				return;
			}
			throw new \DomainException('Liste de révocation du serveur invalide, absente ou périmée.');
		}

		$folder = Vault::directory((int) $conf->entity, true);
		$path = $folder.'/'.hash('sha256', $issuerName.openssl_pkey_get_details($issuer)['key']).'.crl';
		$lock = fopen($path.'.lock', 'c');
		if (!$lock || !flock($lock, LOCK_EX)) {
			throw new \RuntimeException();
		}
		try {
			clearstatcache(true, $path);
			$size = is_file($path) && !is_link($path) ? filesize($path) : 0;
			$cached = $size && $size <= self::MAX_BYTES ? file_get_contents($path, false, null, 0, $size + 1) : '';
			$current = $cached && strlen($cached) === $size ? self::verified($cached, $issuerName, $serial, $issuer) : null;
			unset($cached);
			if ($current && $upload === null) {
				self::authorize($current);
				return;
			}
			$incoming = $upload;
			if ($incoming === null) {
				foreach (array_slice(array_unique($urls), 0, 2) as $url) {
					$incoming = Distribution::download($url);
					if ($incoming !== null) {
						break;
					}
				}
			}
			if (!$incoming) {
				throw new \DomainException('Liste de révocation indisponible. Joignez la liste complète (.crl) fournie par votre autorité au certificat.');
			}
			$list = self::verified($incoming, $issuerName, $serial, $issuer);
			if (!$list || ($current && $list['issued'] <= $current['issued'] && !hash_equals($current['digest'], $list['digest']))) {
				throw new \DomainException('Liste de révocation invalide, périmée ou antérieure à celle déjà contrôlée.');
			}
			$tmp = $path.'.'.bin2hex(random_bytes(12));
			try {
				if (file_put_contents($tmp, $incoming) !== strlen($incoming) || !chmod($tmp, 0600) || !rename($tmp, $path)) {
					throw new \RuntimeException();
				}
			} finally {
				if (file_exists($tmp)) {
					unlink($tmp);
				}
			}
			self::authorize($list);
		} finally {
			fclose($lock);
		}
	}

	/**
	 * Match the exact encoded issuer, verify signed bytes and reject unsupported scopes.
	 *
	 * @param string $bytes PEM or DER
	 * @param string $issuerName Trusted leaf issuer name
	 * @param string $serial Leaf serial number
	 * @param \OpenSSLAsymmetricKey $issuer Public verification key
	 * @return array|null
	 */
	private static function verified(string $bytes, string $issuerName, string $serial, \OpenSSLAsymmetricKey $issuer): ?array
	{
		if (!$bytes || strlen($bytes) > self::MAX_BYTES) {
			return null;
		}
		try {
			$outer = Der::document($bytes, 'X509 CRL');
			$signed = $outer->read(0x30, true);
			$algorithm = $outer->read(0x30);
			$signature = $outer->read(3);
			$outer->end();
			if (($signature[0] ?? '') !== "\0") {
				return null;
			}
			// Exact AlgorithmIdentifier encodings, including parameters.
			$algorithms = [
				'06092a864886f70d01010b0500'=>[OPENSSL_KEYTYPE_RSA, OPENSSL_ALGO_SHA256],
				'06092a864886f70d01010c0500'=>[OPENSSL_KEYTYPE_RSA, OPENSSL_ALGO_SHA384],
				'06092a864886f70d01010d0500'=>[OPENSSL_KEYTYPE_RSA, OPENSSL_ALGO_SHA512],
				'06082a8648ce3d040302'=>[OPENSSL_KEYTYPE_EC, OPENSSL_ALGO_SHA256],
				'06082a8648ce3d040303'=>[OPENSSL_KEYTYPE_EC, OPENSSL_ALGO_SHA384],
				'06082a8648ce3d040304'=>[OPENSSL_KEYTYPE_EC, OPENSSL_ALGO_SHA512],
			];
			$spec = $algorithms[bin2hex($algorithm)] ?? null;
			if (!$spec || openssl_pkey_get_details($issuer)['type'] !== $spec[0]
				|| openssl_verify($signed, substr($signature, 1), $issuer, $spec[1]) !== 1) {
				return null;
			}
			$tbs = (new Der($signed))->sequence();
			$versioned = $tbs->tag() === 2;
			if (($versioned && $tbs->read(2) !== "\x01") || $tbs->read(0x30) !== $algorithm || $tbs->read(0x30) !== $issuerName) {
				return null;
			}
			$issued = $tbs->timestamp();
			$expires = $tbs->timestamp();
			if ($issued > time() || $expires <= time()) {
				return null;
			}
			$revoked = false;
			if ($tbs->tag() === 0x30) {
				$entries = $tbs->sequence();
				while ($entries->tag() !== null) {
					$entry = $entries->sequence();
					if ($entry->serial() === $serial) {
						$revoked = true;
					}
					$entry->timestamp();
					if ($versioned && $entry->tag() === 0x30) {
						self::extensions($entry);
					}
					$entry->end();
				}
			}
			if ($versioned && $tbs->tag() === 0xa0) {
				self::extensions(new Der($tbs->read(0xa0)));
			}
			$tbs->end();
			return ['issued'=>$issued, 'digest'=>hash('sha256', $signed), 'revoked'=>$revoked];
		} catch (\UnexpectedValueException|\ValueError $e) {
			return null;
		}
	}

	/**
	 * Reject delta, scoped, indirect or unknown critical extensions.
	 *
	 * @param Der $extensions DER extensions
	 * @return void
	 */
	private static function extensions(Der $extensions): void
	{
		foreach ($extensions->extensions() as [$oid, $critical]) {
			if ($critical || in_array($oid, ['551d1b', '551d1c', '551d1d'], true)) {
				throw new \UnexpectedValueException();
			}
		}
	}

	/**
	 * Reject revoked signers, including on replacement and activation.
	 *
	 * @param array $list Authenticated status
	 * @return void
	 */
	private static function authorize(array $list): void
	{
		if ($list['revoked']) {
			throw new \DomainException('Le certificat a été révoqué par son autorité. Remplacez-le.');
		}
	}
}

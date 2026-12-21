<?php
declare(strict_types=1);
namespace MailInlineSign;

require_once __DIR__.'/Der.php';
require_once __DIR__.'/Revocation.php';

/**
 * Only PHP's trust store or an explicitly configured CA bundle provides roots.
 */
final class Trust
{
	/**
	 * Check prerequisites without opening a private key.
	 *
	 * @return void
	 */
	public static function ready(): void
	{
		foreach (['openssl_x509_checkpurpose', 'openssl_x509_verify', 'openssl_verify', 'openssl_pkcs7_sign',
			'openssl_pkcs12_read', 'sodium_crypto_secretbox', 'sodium_crypto_secretbox_open'] as $function) {
			if (!function_exists($function)) {
				throw new \DomainException('Fonction PHP indisponible · '.$function);
			}
		}
		foreach (['MAILINLINESIGN_CA_FILE', 'MAILINLINESIGN_CRL_FILE'] as $name) {
			if (defined($name)) {
				$file = constant($name);
				if (!is_string($file) || !str_starts_with($file, '/') || !is_file($file)
					|| !is_readable($file) || (fileperms($file) & 0022)) {
					throw new \DomainException('Fichier protégé invalide ou inaccessible · '.$name);
				}
			}
		}
	}

	/**
	 * Verify the signing certificate before consulting any distribution point.
	 *
	 * @param string $from Sender mailbox
	 * @param array $keys PKCS#12 material
	 * @param string|null $crl Signed list supplied at import
	 * @return void
	 */
	public static function verify(string $from, array $keys, ?string $crl = null): void
	{
		self::ready();
		$leaf = $keys['cert'];
		$extra = $keys['extracerts'] ?? [];
		if (!$extra && !defined('MAILINLINESIGN_CA_FILE')) {
			throw new \DomainException('Incluez le certificat de l’autorité émettrice dans la chaîne du fichier PKCS#12.');
		}
		$dir = sys_get_temp_dir().'/mis-trust-'.bin2hex(random_bytes(16));
		if (!mkdir($dir, 0700)) {
			throw new \DomainException('Dossier temporaire privé indisponible.');
		}
		try {
			$chain = null;
			if ($extra) {
				$chain = $dir.'/chain.pem';
				$pem = implode("\n", $extra);
				if (file_put_contents($chain, $pem) !== strlen($pem)) {
					throw new \RuntimeException();
				}
			}
			// With a configured bundle, use an empty hash directory instead of system CApath.
			$roots = defined('MAILINLINESIGN_CA_FILE') ? [MAILINLINESIGN_CA_FILE, $dir] : [];
			if (@openssl_x509_checkpurpose($leaf, X509_PURPOSE_SMIME_SIGN, $roots, $chain) !== true) {
				throw new \DomainException('Chaîne S/MIME non approuvée. Exportez le .p12 avec les certificats intermédiaires et vérifiez la racine de confiance PHP.');
			}
		} finally {
			if (is_file($dir.'/chain.pem')) {
				unlink($dir.'/chain.pem');
			}
			rmdir($dir);
		}
		self::publicKey($leaf);
		$cert = Der::document($leaf, 'CERTIFICATE')->sequence();
		if ($cert->tag() === 0xa0) {
			$cert->read(0xa0);
		}
		$serial = $cert->serial();
		$cert->read(0x30);
		$issuerName = $cert->read(0x30);
		$cert->read(0x30); // Validity.
		$cert->read(0x30); // Subject.
		$cert->read(0x30); // SubjectPublicKeyInfo.
		foreach ([0x81, 0x82] as $tag) {
			if ($cert->tag() === $tag) {
				$cert->read($tag);
			}
		}
		$addresses = $urls = [];
		if ($cert->tag() === 0xa3) {
			$extensions = new Der($cert->read(0xa3));
			foreach ($extensions->extensions() as [$oid, , $value]) {
				if ($oid === '551d11') { // subjectAltName, rfc822Name only.
					$names = (new Der($value))->sequence();
					while (($tag = $names->tag()) !== null) {
						$name = $names->read($tag);
						if ($tag === 0x81) {
							$addresses[] = $name;
						}
					}
				}
				if ($oid === '551d1f') { // cRLDistributionPoints.
					$urls = self::distributionPoints($value);
				}
			}
		}
		$cert->end();
		$addresses = $addresses ?: (array) (openssl_x509_parse($leaf)['subject']['emailAddress'] ?? []);
		if (!in_array($from, array_map('strtolower', $addresses), true)) {
			throw new \DomainException('Le certificat ne correspond pas à cette adresse d’expédition.');
		}
		$issuer = self::issuer($leaf, $extra);
		Revocation::check($issuerName, $serial, $issuer, $urls, $crl);
	}

	/**
	 * Read direct, unrestricted full-name URI distribution points only.
	 *
	 * @param string $value Certificate extension
	 * @return array
	 */
	private static function distributionPoints(string $value): array
	{
		$points = (new Der($value))->sequence();
		$urls = [];
		while ($points->tag() !== null) {
			$point = $points->sequence();
			if ($point->tag() !== 0xa0) {
				continue;
			}
			$name = new Der($point->read(0xa0));
			if ($point->tag() !== null || $name->tag() !== 0xa0) {
				continue;
			}
			$names = new Der($name->read(0xa0));
			while (($tag = $names->tag()) !== null) {
				$uri = $names->read($tag);
				if ($tag === 0x86) {
					$urls[] = $uri;
				}
			}
		}
		return $urls;
	}

	/**
	 * Enforce minimum key sizes even on hosts with permissive defaults.
	 *
	 * @param string $pem Certificate
	 * @return \OpenSSLAsymmetricKey
	 */
	private static function publicKey(string $pem): \OpenSSLAsymmetricKey
	{
		$key = openssl_pkey_get_public($pem);
		$info = $key ? openssl_pkey_get_details($key) : false;
		$min = [OPENSSL_KEYTYPE_RSA=>2048, OPENSSL_KEYTYPE_EC=>224];
		if (!$info || $info['bits'] < ($min[$info['type']] ?? PHP_INT_MAX)
			|| preg_match('/md[245]|sha1/i', openssl_x509_parse($pem)['signatureTypeSN'] ?? '')) {
			throw new \DomainException('Clé ou algorithme de certificat non pris en charge.');
		}
		return $key;
	}

	/**
	 * Find the key that actually signed the validated leaf, never a user-selected CRL key.
	 *
	 * @param string $leaf Validated certificate
	 * @param array $extra Untrusted intermediate certificates
	 * @return \OpenSSLAsymmetricKey
	 */
	private static function issuer(string $leaf, array $extra): \OpenSSLAsymmetricKey
	{
		if (defined('MAILINLINESIGN_CA_FILE')) {
			preg_match_all('/-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----/s', file_get_contents(MAILINLINESIGN_CA_FILE), $trusted);
			$extra = array_merge($extra, $trusted[0]);
		}
		$issuer = openssl_x509_parse($leaf)['issuer'];
		foreach ($extra as $pem) {
			$info = openssl_x509_parse($pem);
			if (!$info || $info['subject'] !== $issuer || @openssl_x509_verify($leaf, $pem) !== 1) {
				continue;
			}
			$usage = $info['extensions']['keyUsage'] ?? null;
			if (($usage !== null && !str_contains($usage, 'CRL Sign'))
				|| !str_contains($info['extensions']['basicConstraints'] ?? '', 'CA:TRUE')) {
				continue;
			}
			return self::publicKey($pem);
		}
		throw new \DomainException('Autorité émettrice absente. Incluez la chaîne complète de certification dans le .p12.');
	}
}

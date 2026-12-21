<?php
declare(strict_types=1);
namespace MailInlineSign;
require_once __DIR__.'/Trust.php';

/**
 * Validate PKCS#12 imports and produce detached MIME signatures.
 */
final class Signature
{
	/**
	 * Read a server-managed profile only for an authorized send.
	 *
	 * @param int $entity Current entity identifier
	 * @param string $from Normalized sender address
	 * @param string $profile Server profile or certificate material
	 * @return array
	 */
	private static function material(int $entity, string $from, string $profile): array
	{
		if ($entity < 1 || !preg_match('/^[a-z0-9_-]{1,64}$/D', $profile)) {
			throw new \RuntimeException();
		}
		$root = realpath(MAILINLINESIGN_KEY_DIR);
		if (!$root || !is_dir($root) || str_starts_with($root.'/', realpath(DOL_DOCUMENT_ROOT).'/')) {
			throw new \RuntimeException();
		}
		$base = $root.'/'.$entity.'/'.$profile;
		$bundle = self::read($base.'.p12');
		$password = rtrim(self::read($base.'.pass'), "\r\n");
		return self::import($from, $bundle, $password);
	}

	/**
	 * Open a password-protected PKCS#12 archive.
	 *
	 * @param string $from Normalized sender address
	 * @param string $bundle PKCS#12 bytes
	 * @param string $password PKCS#12 password
	 * @param string|null $crl Optional signed revocation list
	 * @return array
	 */
	public static function import(string $from, string $bundle, string $password, ?string $crl = null): array
	{
		if ($password === '' || !@openssl_pkcs12_read($bundle, $keys, $password)) {
			throw new \DomainException('Certificat illisible. Vérifiez le fichier PKCS#12 et son mot de passe.');
		}
		return self::validate($from, $keys, $crl);
	}

	/**
	 * Check mailbox, purpose, validity, private key and trust.
	 *
	 * @param string $from Normalized sender address
	 * @param array $keys Certificate material
	 * @param string|null $crl Optional signed revocation list
	 * @return array
	 */
	public static function validate(string $from, array $keys, ?string $crl = null): array
	{
		$cert = openssl_x509_parse($keys['cert']);
		$extensions = $cert['extensions'] ?? [];
		$now = time();
		if (!$cert) {
			throw new \DomainException('Certificat S/MIME illisible.');
		}
		if ($cert['validFrom_time_t'] > $now || $cert['validTo_time_t'] <= $now
			|| !($cert['purposes'][X509_PURPOSE_SMIME_SIGN][0] ?? false)
			|| str_contains($extensions['basicConstraints'] ?? '', 'CA:TRUE')) {
			throw new \DomainException('Le certificat est hors validité ou ne permet pas la signature de courriels.');
		}
		if (!openssl_x509_check_private_key($keys['cert'], $keys['pkey'])) {
			throw new \DomainException('Clé et certificat incompatibles.');
		}
		Trust::verify($from, $keys, $crl);
		$keys['issuer'] = (string) ($cert['issuer']['CN'] ?? $cert['issuer']['O'] ?? 'Inconnue');
		$keys['fingerprint'] = openssl_x509_fingerprint($keys['cert'], 'sha256');
		$keys['expires'] = $cert['validTo_time_t'];
		return $keys;
	}

	/**
	 * Read a restricted local file.
	 *
	 * @param string $path Local file path
	 * @return string
	 */
	private static function read(string $path): string
	{
		clearstatcache(true, $path);
		if (realpath($path) !== $path || !is_file($path) || !is_readable($path)
			|| (fileperms($path) & 0037) !== 0 || filesize($path) > 1048576) {
			throw new \RuntimeException();
		}
		$data = file_get_contents($path);
		if ($data === false) {
			throw new \RuntimeException();
		}
		return $data;
	}

	/**
	 * Produce a detached signature for the selected mailbox.
	 *
	 * @param int $entity Current entity identifier
	 * @param string $from Normalized sender address
	 * @param string|array $profile Server profile or certificate material
	 * @param string $body MIME entity
	 * @return string
	 */
	public static function sign(int $entity, string $from, string|array $profile, string $body): string
	{
		$keys = is_array($profile) ? self::validate($from, $profile) : self::material($entity, $from, $profile);
		$dir = sys_get_temp_dir().'/mailinlinesign-'.bin2hex(random_bytes(16));
		if (!mkdir($dir, 0700)) {
			throw new \RuntimeException();
		}
		try {
			$chain = null;
			if (!empty($keys['extracerts'])) {
				$chain = $dir.'/chain.pem';
				self::write($chain, implode("\n", $keys['extracerts']));
			}
			self::write($dir.'/mime', $body);
			if (!@openssl_pkcs7_sign($dir.'/mime', $dir.'/signed', $keys['cert'], $keys['pkey'],
				[], PKCS7_BINARY | PKCS7_DETACHED, $chain)) {
				throw new \RuntimeException();
			}
			$signed = file_get_contents($dir.'/signed');
			if (!$signed) {
				throw new \RuntimeException();
			}
			// SMTPs already provides MIME-Version. OpenSSL's wrapper uses LF on Unix.
			$signed = preg_replace('/(?<!\r)\n/', "\r\n", $signed);
			$signed = preg_replace('/\AMIME-Version: 1\.0\r\n/i', '', $signed);
			if (stripos($signed, 'Content-Type: multipart/signed;') !== 0) {
				throw new \RuntimeException();
			}
			return $signed;
		} finally {
			if (function_exists('sodium_memzero')) {
				sodium_memzero($keys['pkey']);
			}
			foreach (['chain.pem', 'mime', 'signed'] as $name) {
				if (is_file($dir.'/'.$name)) {
					unlink($dir.'/'.$name);
				}
			}
			rmdir($dir);
		}
	}

	/**
	 * Write a private file and check the byte count.
	 *
	 * @param string $file File or upload information
	 * @param string $content Prepared content
	 * @return void
	 */
	private static function write(string $file, string $content): void
	{
		if (file_put_contents($file, $content) !== strlen($content)) {
			throw new \RuntimeException();
		}
	}
}

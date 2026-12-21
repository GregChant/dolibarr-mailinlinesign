<?php
declare(strict_types=1);
namespace MailInlineSign;

/**
 * Fetch only signed distribution points from a trusted certificate.
 */
final class Distribution
{
	/**
	 * Accept conventional public CA endpoints, without credentials or redirection.
	 *
	 * @param string $url Signed distribution point
	 * @return string|null
	 */
	public static function download(string $url): ?string
	{
		if (!function_exists('curl_init') || !function_exists('gethostbynamel')
			|| !preg_match('~\A(https?)://([a-z0-9.-]+\.[a-z]{2,63})(/[a-z0-9._/+=%?&,-]+)\z~iD', $url, $parts)
			|| strlen($url) > 2048 || !filter_var($parts[2], FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) {
			return null;
		}
		$host = strtolower($parts[2]);
		$ip = self::publicIp($host);
		if (!$ip) {
			return null;
		}
		$port = strtolower($parts[1]) === 'https' ? 443 : 80;
		$data = '';
		$curl = curl_init($url);
		// Pin the checked address and bound the received bytes even for chunked replies.
		if (!$curl || !curl_setopt_array($curl, [
			CURLOPT_RESOLVE=>[$host.':'.$port.':'.$ip], CURLOPT_PROXY=>'', CURLOPT_FOLLOWLOCATION=>false,
			CURLOPT_SSL_VERIFYPEER=>true, CURLOPT_SSL_VERIFYHOST=>2, CURLOPT_CONNECTTIMEOUT=>3, CURLOPT_TIMEOUT=>18,
			CURLOPT_WRITEFUNCTION=>static function ($handle, string $chunk) use (&$data): int {
				if (strlen($data) + strlen($chunk) > Revocation::MAX_BYTES) {
					return 0;
				}
				$data .= $chunk;
				return strlen($chunk);
			},
		])) {
			return null;
		}
		return curl_exec($curl) === true && curl_getinfo($curl, CURLINFO_RESPONSE_CODE) === 200 ? $data : null;
	}

	/**
	 * Resolve and pin one public IPv4 address for a validated host name.
	 *
	 * @param string $host Server name
	 * @return string|null
	 */
	public static function publicIp(string $host): ?string
	{
		require_once DOL_DOCUMENT_ROOT.'/core/lib/geturl.lib.php';
		$ip = gethostbynamel($host)[0] ?? '';
		if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)
			|| isIPAllowed($ip, 0) !== '' || preg_match('/^(?:100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|198\.1[89]\.|192\.0\.0\.|2(?:2[4-9]|3\d)\.)/', $ip)) {
			return null;
		}
		return $ip;
	}
}

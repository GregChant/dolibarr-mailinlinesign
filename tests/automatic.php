<?php
declare(strict_types=1);
namespace MailInlineSign;

require __DIR__.'/storage.php';

/**
 * Simulate DNS without leaving the process.
 *
 * @param string $host Signed host
 * @return array
 */
function gethostbynamel(string $host): array
{
	check($host === 'crl.example.test', 'only the signed host may be resolved');
	return [$GLOBALS['resolved']];
}

/**
 * Simulate a public CA endpoint without a network connection.
 *
 * @param string $url Certificate URL
 * @return object
 */
function curl_init(string $url): object
{
	check($url === 'https://crl.example.test/status.crl', 'signed distribution point');
	$GLOBALS['requests']++;
	return new \stdClass();
}

/**
 * Check transfer restrictions.
 *
 * @param object $curl Test request
 * @param array $options Request options
 * @return bool
 */
function curl_setopt_array(object $curl, array $options): bool
{
	check($options[CURLOPT_RESOLVE] === ['crl.example.test:443:'.$GLOBALS['resolved']], 'address pinning');
	check(!$options[CURLOPT_FOLLOWLOCATION] && $options[CURLOPT_PROXY] === '' && $options[CURLOPT_SSL_VERIFYPEER], 'safe download');
	$curl->writer = $options[CURLOPT_WRITEFUNCTION];
	return true;
}

/**
 * Pass a signed fixture to the real response handler.
 *
 * @param object $curl Test request
 * @return bool
 */
function curl_exec(object $curl): bool
{
	$body = file_get_contents(DOL_DATA_ROOT.'/valid.der');
	return ($curl->writer)($curl, $body) === strlen($body);
}

/**
 * Report success without external I/O.
 *
 * @param object $curl Test request
 * @param int $flag Information field
 * @return int
 */
function curl_getinfo(object $curl, int $flag): int
{
	return 200;
}

$conf->entity = 3;
$requests = 0;
$resolved = '127.0.0.1';
$bundle = file_get_contents(MAILINLINESIGN_KEY_DIR.'/1/test.p12');
$password = trim(file_get_contents(MAILINLINESIGN_KEY_DIR.'/1/test.pass'));
$import = static fn () => Signature::import('sender@example.test', $bundle, $password);
rejected($import, 'private network');
check($requests === 0, 'private network access');
$resolved = '93.184.216.34';
$import();
$import();
check($requests === 1, 'cache reused');
$cache = glob(Vault::directory(3, false).'/*.crl')[0];
copy(DOL_DATA_ROOT.'/expired.pem', $cache);
$import();
check($requests === 2, 'automatic refresh after expiry');
echo DOL_VERSION." distribution point and refresh OK\n";

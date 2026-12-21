<?php
declare(strict_types=1);
namespace MailInlineSign;

require_once __DIR__.'/SocketMessage.php';
require_once __DIR__.'/Distribution.php';
require_once __DIR__.'/SmtpProfile.php';

/**
 * Apply one account after CMailFile has finished preparing its socket.
 */
final class SmtpTransport extends SocketMessage
{
	private bool $failed = true;
	private bool $probe = false;
	private bool $authenticated = false;
	private bool $accepted = false;
	private string $bounce = '';

	/**
	 * Carry references only. Do not attach plaintext credentials to mail objects.
	 *
	 * @param \SMTPs $envelope Native envelope
	 * @param string $body Prepared MIME body
	 * @param string $key Selected vault entry
	 * @param int $entity Current entity
	 * @param string $revision Expected vault generation
	 */
	public function __construct(\SMTPs $envelope, string $body, private string $key, private int $entity, private string $revision)
	{
		parent::__construct($envelope, $body);
	}

	/**
	 * Probe credentials and any alternate reverse path without sending recipients or DATA.
	 *
	 * @param array $settings Validated metadata
	 * @param string $password User-supplied password
	 * @return bool
	 */
	public static function testConnection(array $settings, string $password): bool
	{
		$envelope = new \SMTPs();
		$envelope->setFrom($settings['from']);
		$test = new self($envelope, '', '', 0, '');
		$test->probe = true;
		return $test->connect($settings, $password);
	}

	/**
	 * Recheck sender authorization immediately before opening the connection.
	 *
	 * @return bool
	 */
	public function sendMsg(): bool
	{
		$this->failed = true;
		$this->setPW('');
		$this->setToken('');
		try {
			$vault = new Vault($this->entity);
			$from = strtolower(trim($this->getFrom('addr'), '<>'));
			if ($vault->revision() !== $this->revision || SmtpProfile::selected($vault, $from) !== $this->key) {
				return false;
			}
			$this->failed = !$this->connect($vault->smtpSettings($this->key), $vault->smtpPassword($this->key));
		} catch (\Throwable $error) {
			$this->failed = true;
		}
		return !$this->failed;
	}

	/**
	 * Resolve the selected server before supplying credentials to the native client.
	 *
	 * @param array $settings Account metadata
	 * @param string $password SMTP secret
	 * @return bool
	 */
	private function connect(array $settings, string $password): bool
	{
		$settings = SmtpProfile::effective($settings);
		$ip = Distribution::publicIp($settings['host']);
		if (!$ip || !function_exists('stream_socket_client') || empty($password) || empty($settings['login'])) {
			return false;
		}
		return $this->exchange($settings, $password, $ip);
	}

	/**
	 * Use pinned DNS, strict certificate checks and the native SMTP dialogue.
	 *
	 * @param array $settings Account metadata
	 * @param string $password SMTP secret
	 * @param string $ip Validated address
	 * @return bool
	 */
	private function exchange(array $settings, string $password, string $ip): bool
	{
		$this->authenticated = false;
		$this->accepted = false;
		$address = Routing::bounce($settings);
		$this->bounce = $address === $settings['from'] ? '' : $address;
		$this->setDebug(false);
		$this->setSMTPTimeout(15);
		$this->setHost(($settings['security'] === 'tls' ? 'ssl://' : 'tls://').$ip);
		$this->setPort($settings['port']);
		$this->setOptions(['ssl'=>[
			'peer_name'=>$settings['host'], 'SNI_enabled'=>true, 'verify_peer'=>true,
			'verify_peer_name'=>true, 'allow_self_signed'=>false,
			'crypto_method'=>STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,
		]]);
		$auth = SmtpProfile::authentication();
		if (method_exists($this, 'setAuthType')) {
			$this->setAuthType($auth);
		}
		$this->setID($settings['login']);
		$this->setPW($password);
		try {
			$result = parent::sendMsg();
			return $this->authenticated && ($this->probe ? $this->accepted : ($result && !parent::getErrors()));
		} catch (\Throwable $error) {
			return false;
		} finally {
			$this->setPW('');
			$this->setID('');
			$this->log = '';
			if (is_resource($this->socket)) {
				fclose($this->socket);
			}
		}
	}

	/**
	 * Probe at most MAIL FROM. Never send credentials on cleartext.
	 *
	 * @param string $_strSend SMTP command
	 * @param string|null $_returnCode Expected reply
	 * @param string $CRLF Line ending
	 * @return bool|null
	 */
	public function socket_send_str($_strSend, $_returnCode = null, $CRLF = "\r\n") // phpcs:ignore PEAR.NamingConventions.ValidFunctionName.ScopeNotCamelCaps -- Native SMTPs method.
	{
		if (str_starts_with($_strSend, 'AUTH ')) {
			$protocol = stream_get_meta_data($this->socket)['crypto']['protocol'] ?? '';
			if (!in_array($protocol, ['TLSv1.2', 'TLSv1.3'], true)) {
				throw new \RuntimeException();
			}
		}
		if (str_starts_with($_strSend, 'MAIL FROM:')) {
			if (!$this->authenticated) {
				throw new \RuntimeException();
			}
			if ($this->bounce !== '') {
				$_strSend = 'MAIL FROM: <'.$this->bounce.'>';
			}
			if ($this->probe) {
				$this->accepted = $this->bounce === '' || parent::socket_send_str($_strSend, '250');
				parent::socket_send_str('QUIT');
				return false;
			}
		}
		$result = parent::socket_send_str($_strSend, $_returnCode, $CRLF);
		if ($_returnCode && !$result) {
			throw new \RuntimeException();
		}
		if ($_returnCode === '235') {
			$this->authenticated = (bool) $result;
		}
		return $result;
	}

	/**
	 * CMailFile inspects this result even when sendMsg returned false.
	 *
	 * @return string
	 */
	public function getErrors(): string
	{
		return $this->failed ? 'Échec du compte SMTP personnalisé. Vérifiez la connexion, les identifiants et l’adresse de retour.' : '';
	}
}

<?php
declare(strict_types=1);
namespace MailInlineSign;

/**
 * CMailFile configures host, authentication and retry after sendMail.
 * Reuse the prepared envelope and headers, overriding only the MIME entity.
 */
class SocketMessage extends \SMTPs
{
	/**
	 * Preserve the original SMTP connection options.
	 *
	 * @param \SMTPs $envelope Original transport
	 * @param string $content Prepared content
	 */
	public function __construct(private \SMTPs $envelope, private string $content)
	{
		// No public getter for these TLS/socket options in Dolibarr 23/24.
		// Fail before transport if the contract changes, never drop TLS settings.
		$options = new \ReflectionProperty(\SMTPs::class, '_options');
		$this->setOptions($options->getValue($envelope));
		$this->setSMTPTimeout($envelope->getSMTPTimeout());
	}

	/**
	 * Reuse the original routing headers.
	 *
	 * @return string
	 */
	public function getHeader()
	{
		return $this->envelope->getHeader();
	}

	/**
	 * Preserve the native Errors-To header accessor independently of MAIL FROM.
	 *
	 * @param true|string $_part Address component
	 * @return string|array
	 */
	public function getErrorsTo($_part = true)
	{
		return $this->envelope->getErrorsTo($_part);
	}

	/**
	 * Read the original sender or a component of its address.
	 *
	 * @param true|string $_part Address component
	 * @return null|string|array
	 */
	public function getFrom($_part = true)
	{
		return $this->envelope->getFrom($_part);
	}

	/**
	 * Return the original visible recipients.
	 *
	 * @return string
	 */
	public function getTo()
	{
		return $this->envelope->getTo();
	}

	/**
	 * Return the original carbon copy recipients.
	 *
	 * @return string
	 */
	public function getCC()
	{
		return $this->envelope->getCC();
	}

	/**
	 * Return the original blind carbon copy recipients.
	 *
	 * @return string
	 */
	public function getBCC()
	{
		return $this->envelope->getBCC();
	}

	/**
	 * Delegate recipient resolution to the original SMTP envelope.
	 *
	 * @return string[]
	 */
	public function get_RCPT_list() // phpcs:ignore PEAR.NamingConventions.ValidFunctionName.ScopeNotCamelCaps -- Native SMTPs method.
	{
		return $this->envelope->get_RCPT_list();
	}


	/**
	 * Supply the prepared MIME entity to the socket transport.
	 *
	 * @return string
	 */
	public function getBodyContent()
	{
		return $this->content;
	}
}

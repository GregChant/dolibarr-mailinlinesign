<?php
declare(strict_types=1);
namespace MailInlineSign;

/**
 * Build signed MIME entities or repair native image references.
 */
final class Content
{
	/**
	 * Generate a unique MIME content identifier.
	 *
	 * @return string
	 */
	private static function newId(): string
	{
		return bin2hex(random_bytes(16)).'@images.dolibarr.invalid';
	}

	/**
	 * Repair matching HTML references and Content-ID headers.
	 *
	 * @param \CMailFile $mail Outgoing message
	 * @return string
	 */
	public static function repair(\CMailFile $mail): string
	{
		$body = $mail->smtps->getBodyContent();
		$changes = [];
		foreach ($mail->images_encoded as $image) {
			$cid = $image['cid'];
			$header = "\r\nContent-ID: <".$cid.">";
			$link = 'src="cid:'.$cid.'"';
			if (!str_contains($body, $link)) {
				continue;
			}
			$id = self::newId();
			$changes[$link] = 'src="cid:'.$id.'"';
			foreach ([" \r\n", "\r\n"] as $end) {
				if (str_contains($body, $header.$end)) {
					$changes[$header.$end] = "\r\nContent-ID: <".$id.">\r\n";
					continue 2;
				}
			}
			throw new \RuntimeException();
		}
		return strtr($body, $changes);
	}

	/**
	 * Build a transfer-safe MIME entity using the bundled Swift library.
	 *
	 * @param \CMailFile $mail Outgoing message
	 * @return string
	 */
	public static function forSignature(\CMailFile $mail): string
	{
		// Use the MIME library shipped in Dolibarr, without invoking its mail transport.
		require_once DOL_DOCUMENT_ROOT.'/includes/swiftmailer/lexer/lib/Doctrine/Common/Lexer/AbstractLexer.php';
		require_once DOL_DOCUMENT_ROOT.'/includes/swiftmailer/autoload.php';
		require_once DOL_DOCUMENT_ROOT.'/includes/swiftmailer/lib/swift_required.php';

		$charset = $mail->smtps->getCharSet();
		$parts = [];
		if ($mail->msgishtml) {
			$html = $mail->checkIfHTML($mail->html);
			$images = [];
			$links = [];
			foreach ($mail->images_encoded as $image) {
				$old = 'cid:'.$image['cid'];
				if (isset($links[$old]) || !str_contains($html, $old)) {
					continue;
				}
				$bytes = base64_decode($image['image_encoded'], true);
				if (!$bytes || !str_starts_with($image['content_type'], 'image/')) {
					throw new \RuntimeException();
				}
				$part = new \Swift_Image($bytes, basename($image['name']), $image['content_type']);
				$part->setId(self::newId());
				$links[$old] = 'cid:'.$part->getId();
				$images[] = $part;
			}
			$html = strtr($html, $links);
			$plain = preg_replace('~<head\b[^>]*>.*?</head>|<br\s*/?>~is', "\n", $html);
			$plain = trim(html_entity_decode(strip_tags($plain), ENT_QUOTES | ENT_HTML5, $charset));
			$parts[] = self::text($plain, 'text/plain', $charset);
			$parts[] = self::text($html, 'text/html', $charset);
			array_push($parts, ...$images);
		} else {
			$parts[] = self::text($mail->msg, 'text/plain', $charset);
		}
		foreach ($mail->filename_list ?? [] as $index => $path) {
			if (!$path || !empty($mail->cid_list[$index])) {
				continue;
			}
			if (!is_file($path) || !is_readable($path)) {
				throw new \RuntimeException();
			}
			$file = \Swift_Attachment::fromPath($path, $mail->mimetype_list[$index] ?? null);
			$file->setFilename(basename(($mail->mimefilename_list[$index] ?? '') ?: $path));
			$parts[] = $file;
		}
		$entity = count($parts) === 1 ? $parts[0] : (new \Swift_MimePart())->setChildren($parts);
		return $entity->toString();
	}

	/**
	 * Encode a normalized text component as base64.
	 *
	 * @param string $content Prepared content
	 * @param string $type MIME type
	 * @param string $charset Message character set
	 * @return \Swift_MimePart
	 */
	private static function text(string $content, string $type, string $charset): \Swift_MimePart
	{
		$part = new \Swift_MimePart(preg_replace('/\r\n?|\n/', "\r\n", $content), $type, $charset);
		return $part->setEncoder(new \Swift_Mime_ContentEncoder_Base64ContentEncoder());
	}
}

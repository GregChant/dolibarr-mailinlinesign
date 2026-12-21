<?php
declare(strict_types=1);
namespace MailInlineSign;

/**
 * Bounded cursor for definite-length, single-octet DER tags.
 * No recursion, algorithm implementation or certificate trust decisions.
 */
final class Der
{
	private int $offset = 0;
	private int $limit;

	/**
	 * Open one bounded byte string.
	 *
	 * @param string $data DER bytes
	 */
	public function __construct(private string $data)
	{
		$this->limit = strlen($data);
	}

	/**
	 * Read a DER object or decode a single PEM block.
	 *
	 * @param string $bytes PEM or DER bytes
	 * @param string $label Expected PEM label
	 * @return self
	 */
	public static function document(string $bytes, string $label): self
	{
		if (!str_starts_with($bytes, "\x30")) {
			$bytes = trim($bytes);
			$begin = '-----BEGIN '.$label.'-----';
			$end = '-----END '.$label.'-----';
			if (!str_starts_with($bytes, $begin) || !str_ends_with($bytes, $end)) {
				throw new \UnexpectedValueException();
			}
			$bytes = base64_decode(substr($bytes, strlen($begin), -strlen($end)), true);
			if (!$bytes) {
				throw new \UnexpectedValueException();
			}
		}
		$document = new self($bytes);
		$sequence = $document->sequence();
		$document->end();
		return $sequence;
	}

	/**
	 * Peek at the next tag without consuming it.
	 *
	 * @return int|null
	 */
	public function tag(): ?int
	{
		return $this->offset < $this->limit ? ord($this->data[$this->offset]) : null;
	}

	/**
	 * Consume exactly one value. Reject indefinite, overlong and truncated lengths.
	 *
	 * @param int $tag Expected type
	 * @param bool $encoded Include original tag and length in the result
	 * @return string
	 */
	public function read(int $tag, bool $encoded = false): string
	{
		$start = $this->offset;
		$content = $this->consume($tag);
		$begin = $encoded ? $start : $content;
		return substr($this->data, $begin, $this->offset - $begin);
	}

	/**
	 * Advance within the enclosing sequence without copying its payload.
	 *
	 * @param int $tag Expected type
	 * @return int Content offset
	 */
	private function consume(int $tag): int
	{
		$start = $this->offset;
		if ($this->tag() !== $tag || ($tag & 31) === 31 || $start + 1 >= $this->limit) {
			throw new \UnexpectedValueException();
		}
		$this->offset += 2;
		$size = ord($this->data[$start + 1]);
		if ($size >= 128) {
			$count = $size - 128;
			if ($count < 1 || $count > 4 || $this->offset + $count > $this->limit || $this->data[$this->offset] === "\0") {
				throw new \UnexpectedValueException();
			}
			$size = 0;
			for ($i = 0; $i < $count; $i++) {
				$size = ($size << 8) | ord($this->data[$this->offset++]);
			}
			if ($size < 128) {
				throw new \UnexpectedValueException();
			}
		}
		if ($size > $this->limit - $this->offset) {
			throw new \UnexpectedValueException();
		}
		$begin = $this->offset;
		$this->offset += $size;
		return $begin;
	}

	/**
	 * Enter a sequence.
	 *
	 * @return self
	 */
	public function sequence(): self
	{
		$begin = $this->consume(0x30);
		$child = new self($this->data);
		$child->offset = $begin;
		$child->limit = $this->offset;
		return $child;
	}

	/**
	 * Consume a non-negative, minimally encoded certificate serial number.
	 *
	 * @return string
	 */
	public function serial(): string
	{
		$value = $this->read(2);
		if ($value === '' || strlen($value) > 21 || ord($value[0]) >= 128
			|| ($value[0] === "\0" && isset($value[1]) && ord($value[1]) < 128)) {
			throw new \UnexpectedValueException();
		}
		return $value;
	}

	/**
	 * Read an RFC 5280 UTC time without accepting calendar normalization.
	 *
	 * @return int
	 */
	public function timestamp(): int
	{
		if ($this->tag() === 0x17) {
			$value = $this->read(0x17);
			if (!preg_match('/^[0-9]{12}Z$/D', $value)) {
				throw new \UnexpectedValueException();
			}
			$value = ($value[0] >= '5' ? '19' : '20').$value;
		} else {
			$value = $this->read(0x18);
		}
		$format = 'YmdHis\\Z';
		$date = \DateTimeImmutable::createFromFormat('!'.$format, $value, new \DateTimeZone('UTC'));
		if (!$date || $date->format($format) !== $value) {
			throw new \UnexpectedValueException();
		}
		return $date->getTimestamp();
	}

	/**
	 * Read extension identifiers, critical flags and unwrapped octet strings.
	 *
	 * @return \Generator
	 */
	public function extensions(): \Generator
	{
		$all = $this->sequence();
		$seen = [];
		while ($all->tag() !== null) {
			$entry = $all->sequence();
			$oid = bin2hex($entry->read(6));
			if (isset($seen[$oid]) || count($seen) >= 128 || $oid === '') {
				throw new \UnexpectedValueException();
			}
			$seen[$oid] = true;
			$critical = $entry->tag() === 1;
			if ($critical && $entry->read(1) !== "\xff") {
				throw new \UnexpectedValueException();
			}
			$value = $entry->read(4);
			$entry->end();
			yield [$oid, $critical, $value];
		}
		$this->end();
	}

	/**
	 * Reject any unexpected field.
	 *
	 * @return void
	 */
	public function end(): void
	{
		if ($this->tag() !== null) {
			throw new \UnexpectedValueException();
		}
	}
}

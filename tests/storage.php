<?php
declare(strict_types=1);
require __DIR__.'/fixture.php';
require dirname(__DIR__).'/src/Vault.php';
require dirname(__DIR__).'/src/Signature.php';


/**
 * Retrieve the encrypted fixture setting.
 *
 * @param mixed $db Fixture db
 * @param mixed $name Fixture name
 * @param int $entity Fixture entity
 * @return string
 */
function dolibarr_get_const($db, $name, $entity)
{
	return dolDecrypt($GLOBALS['stored'][$entity][$name] ?? '');
}

/**
 * Simulate encrypted storage and database failures.
 *
 * @param mixed $db Fixture db
 * @param mixed $name Fixture name
 * @param mixed $value Fixture value
 * @param mixed $type Fixture type
 * @param mixed $visible Fixture visible
 * @param mixed $note Fixture note
 * @param int $entity Fixture entity
 * @return int
 */
function dolibarr_set_const($db, $name, $value, $type, $visible, $note, $entity)
{
	global $stored, $conf, $unavailable;
	if ($unavailable) {
		return -1;
	}
	$stored[$entity][$name] = dolEncrypt($value);
	$conf->global->$name = $value;
	return 1;
}

/**
 * Assert that an unsafe operation fails.
 *
 * @param callable $operation Fixture operation
 * @param string $label Fixture label
 * @return void
 */
function rejected(callable $operation, string $label): void
{
	try {
		$operation();
	} catch (RuntimeException|DomainException $e) {
		return;
	}
	throw new RuntimeException('Did not reject '.$label);
}
$unavailable = false;
$conf->file->instance_unique_id = bin2hex(random_bytes(24));

<?php
declare(strict_types=1);

require __DIR__.'/storage.php';
require dirname(__DIR__).'/src/Settings.php';

if (!function_exists('isHTTPS')) {
	/**
	 * Simulate the HTTPS helper provided by functions.lib.php in Dolibarr 23.
	 *
	 * @return bool
	 */
	function isHTTPS(): bool
	{
		return $_SERVER['HTTPS'] === 'on';
	}
}

/**
 * Simulate two active internal accounts.
 */
class Form
{
	/**
	 * Return the fixture choices.
	 *
	 * @return array
	 */
	public function select_dolusers(): array // phpcs:ignore PEAR.NamingConventions.ValidFunctionName.ScopeNotCamelCaps -- Native Dolibarr method.
	{
		return [17=>'Admin', 18=>'Employee'];
	}

	/**
	 * Render no choices.
	 *
	 * @return string
	 */
	public static function multiselectarray(): string
	{
		return '';
	}
}

/**
 * Escape the template output.
 *
 * @param string $value Input
 * @return string
 */
function dol_escape_htmltag(string $value): string
{
	return htmlspecialchars($value, ENT_QUOTES);
}

/**
 * Return a test token.
 *
 * @return string
 */
function newToken(): string
{
	return 'synthetic';
}

/**
 * Format a fixture timestamp.
 *
 * @param int $value Timestamp
 * @return string
 */
function dol_print_date(int $value): string
{
	return (string) $value;
}

/**
 * Simulate a user without an enforced landing page.
 *
 * @param string $name Option
 * @param string $default Default value
 * @return string
 */
function getDolUserString(string $name, string $default): string
{
	return $default;
}

/**
 * Build a local URL for a fixture module.
 *
 * @param string $path Relative path
 * @param int $type Native mode
 * @return string
 */
function dol_buildpath(string $path, int $type): string
{
	return '/erp/custom'.$path;
}

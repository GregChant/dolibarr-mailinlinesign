<?php
require __DIR__.'/fixture.php';
require dirname(__DIR__).'/core/modules/modMailinlinesign.class.php';
require DOL_DOCUMENT_ROOT.'/core/lib/admin.lib.php';

/**
 * Implement the Dolibarr dol_buildpath contract for CLI tests.
 *
 * @param mixed $path Fixture path
 * @param mixed $mode Fixture mode
 * @return string
 */
function dol_buildpath($path, $mode)
{
	return '/erp/custom'.$path;
}

/**
 * Replay the version-specific tab hook contract.
 *
 * @param mixed $conf Fixture conf
 * @param mixed $langs Fixture langs
 * @param mixed $object Fixture object
 * @param array $head Fixture head
 * @param mixed $h Fixture h
 * @param mixed $type Fixture type
 * @param mixed $mode Fixture mode
 * @return void
 */
function complete_head_from_modules($conf, $langs, $object, &$head, &$h, $type, $mode)
{
	global $hookmanager;
	$parameters = ['head'=>&$head, 'mode'=>$mode];
	if (version_compare(DOL_VERSION, '24', '>=')) {
		$parameters['type'] = $type;
	}
	$hookmanager->executeHooks('completeTabsHead', $parameters, $object);
}
$langs = new class {

	/**
	 * Implement the Dolibarr trans contract for CLI tests.
	 *
	 * @param mixed $k Fixture k
	 * @param mixed ...$params Fixture params
	 * @return string
	 */
	public function trans($k, ...$params)
	{
		return $k;
	}

	/**
	 * Implement the Dolibarr transnoentitiesnoconv contract for CLI tests.
	 *
	 * @param mixed $k Fixture k
	 * @return string
	 */
	public function transnoentitiesnoconv($k)
	{
		return $k;
	}
};
$conf->modules_parts['hooks']['mailinlinesign'] = (new modMailinlinesign(null))->module_parts['hooks'];
$descriptor = new modMailinlinesign(null);
check($descriptor->numero === 469315 && array_column($descriptor->rights, 0) === [469315, 469316, 469317], 'permission allocation');
$hookmanager = new HookManager(null);
$hookmanager->initHooks(['main']);
$user->admin = 1;
$head = email_admin_prepare_head();
check(in_array('mailinlinesign', array_column($head, 2), true), 'missing tab');
$user->admin = 0;
check(!in_array('mailinlinesign', array_column(email_admin_prepare_head(), 2), true), 'tab visible to non-admin');
$personal = [['/erp/user/card.php?id=17', 'User', 'user']];
$h = 1;
complete_head_from_modules($conf, $langs, $user, $personal, $h, 'user', 'add');
check(($personal[1][2] ?? '') === 'mailinlinesign_smtp', 'missing personal SMTP tab');
$other = [['/erp/user/card.php?id=18', 'User', 'user']];
complete_head_from_modules($conf, $langs, (object) ['id'=>18], $other, $h, 'user', 'add');
check(count($other) === 1, 'another user SMTP tab exposed');
echo DOL_VERSION." tab OK\n";
if (!defined('MAIN_DB_PREFIX')) {
	define('MAIN_DB_PREFIX', 'llx_');
}
$occupied = new class {
	/**
	 * Simulate an identifier occupied by an unrelated module.
	 *
	 * @param string $sql Permission preflight
	 * @return bool
	 */
	public function query(string $sql): bool
	{
		check(str_contains($sql, '469315,469316,469317'), 'preflight range');
		return true;
	}

	/**
	 * Simulate the conflicting definition found on the instance.
	 *
	 * @param bool $result Fixture result
	 * @return object
	 */
	public function fetch_object(bool $result): object // phpcs:ignore PEAR.NamingConventions.ValidFunctionName.ScopeNotCamelCaps -- Native DoliDB method.
	{
		return (object) ['id'=>469316, 'module'=>'other', 'perms'=>'delegate'];
	}
};
check((new modMailinlinesign($occupied))->init() < 0, 'permission collision');

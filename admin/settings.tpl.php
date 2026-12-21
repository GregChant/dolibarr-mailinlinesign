<?php
use MailInlineSign\Policy;
use MailInlineSign\Settings;
use MailInlineSign\TestMail;

if (!defined('DOL_DOCUMENT_ROOT')) {
	exit;
}
/** @var Settings $settings */
$esc = static fn ($s) => dol_escape_htmltag((string) $s);
$begin = static function (string $operation, string $from = '') use ($settings, $esc, $url): void {
	print '<form method="post" action="'.$esc($url).'" enctype="multipart/form-data" autocomplete="off">';
	print '<input type="hidden" name="token" value="'.$esc(newToken()).'">';
	print '<input type="hidden" name="revision" value="'.$esc($settings->vault->revision()).'">';
	print '<input type="hidden" name="operation" value="'.$operation.'">';
	if ($from !== '') {
		print '<input type="hidden" name="sender" value="'.$esc($from).'">';
	}
};
$end = static function (string $label, string $confirm = '') use ($esc): void {
	if ($confirm !== '') {
		print '<label><input type="checkbox" name="confirm" value="1" required> '.$esc($confirm).'</label> ';
	}
	print '<button class="button small" type="submit">'.$esc($label).'</button></form>';
};
$selfAddresses = $settings->selfSigningAddresses();
$upload = static function (string $from) use ($begin, $end, $selfAddresses, $settings, $user, $esc): void {
	$begin($from ? 'renew' : 'create', $from);
	if (!$from) {
		print '<p><label>Adresse d’expédition <input type="email" name="sender" required placeholder="offres@example.org"></label></p>';
	} else {
		print '<p>Fournissez le nouveau fichier et son mot de passe pour <strong>'.$esc($from).'</strong>. Les signataires et le réglage de signature automatique seront conservés.</p>';
	}
	print '<p><label>Certificat (1 Mo maximum) <input type="file" name="certificate" accept=".p12,.pfx" required></label></p>';
	print '<p><label>Mot de passe du fichier <input type="password" autocomplete="new-password" name="mis_password" required></label></p>';
	if (!defined('MAILINLINESIGN_CRL_FILE')) {
		print '<details><summary>Liste de révocation facultative</summary>';
		print '<p>Laissez ce champ vide pour télécharger la liste depuis l’adresse du certificat. Si elle est inaccessible, joignez la liste complète et signée de votre autorité.</p>';
		print '<label>Liste de révocation (32 Mio maximum, selon la limite PHP) <input type="file" name="revocation" accept=".crl,.der,.pem"></label></details>';
	}
	if ($selfAddresses && (!$from || (in_array($from, $selfAddresses, true) && !in_array((int) $user->id, $settings->profiles[$from]['users'], true)))) {
		$eligible = $from ?: implode(' ou ', $selfAddresses);
		print '<p><label><input type="checkbox" name="mis_self_sign" value="1"> M’autoriser à signer avec ce certificat</label>';
		print '<br><span class="opacitymedium">Adresse d’expédition requise · '.$esc($eligible).'</span></p>';
	}
	$end($from ? 'Valider le certificat' : 'Importer le certificat');
};

$edit = $settings->secure && Policy::recent();
print '<h2>Images intégrées</h2>';
if (!$settings->secure) {
	print '<p class="warning">Ouvrez Dolibarr en HTTPS pour modifier les réglages.</p>';
}
if ($settings->mode !== 'smtps') {
	print '<p class="warning">Sélectionnez SMTP/SMTPS avec sockets dans les réglages des e-mails sortants.</p>';
}
if (!getDolGlobalString('MAIN_MAIL_ADD_INLINE_IMAGES_IF_DATA')) {
	print '<p class="warning">Vérifiez MAIN_MAIL_ADD_INLINE_IMAGES_IF_DATA dans Configuration → Divers.</p>';
}
print '<p>Correction des logos et images collées <strong>'.($settings->images ? 'activée' : 'désactivée').'</strong></p>';
if ($settings->secure && $settings->manage) {
	$begin('images');
	print '<input type="hidden" name="disable" value="'.(int) $settings->images.'">';
	$end($settings->images ? 'Désactiver' : 'Activer');
}
print '<p class="opacitymedium">Les messages signés intègrent toujours leurs images.</p>';
print '<h2 id="mis-manage">Signatures S/MIME</h2>';
if ($settings->manage) {
	print '<h3>Compatibilité de l’hébergement</h3><ul>';
	foreach ($settings->diagnostics() as [$ok, $message]) {
		print '<li class="'.($ok ? 'ok' : 'warning').'">'.($ok ? 'OK · ' : 'À vérifier · ').$esc($message).'</li>';
	}
	print '</ul>';
	print '<p>'.(defined('MAILINLINESIGN_CA_FILE') ? 'Autorités définies sur le serveur.' : 'Autorités de confiance de PHP.'). ' Incluez la chaîne de certification dans le fichier .p12 ou .pfx.</p>';
	if (defined('MAILINLINESIGN_CRL_FILE')) {
		print '<p>Liste de révocation gérée sur le serveur.</p>';
	} elseif (function_exists('curl_init') && function_exists('gethostbynamel')) {
		print '<p>Révocation vérifiée à chaque signature. Renouvellement automatique depuis l’autorité si son adresse est accessible. Aucun message ni clé ne lui est transmis.</p>';
	} else {
		print '<p class="warning">Téléchargement indisponible. Joignez une liste de révocation valide à l’import puis renouvelez-la avant expiration.</p>';
	}
	print '<p class="opacitymedium">La compatibilité du certificat et de son autorité sera contrôlée à l’import. La correction des images fonctionne sans certificat.</p>';
}
$smtpPage = dol_buildpath('/mailinlinesign/admin/smtp.php', 1);
if (Policy::allowed('sign')) {
	print '<p><a class="butAction" href="'.$esc($smtpPage.'?id='.(int) $user->id).'">Mon compte SMTP</a></p>';
}
$locked = $settings->secure && !$edit && ($settings->manage || $settings->delegate);
$returnPath = $locked ? Settings::returnPath($url) : '';
$reconnect = static function (string $label, string $section) use ($esc, $returnPath): void {
	if (!$returnPath) {
		return;
	}
	print '<form method="post" action="'.$esc(DOL_URL_ROOT.'/user/logout.php').'">';
	print '<input type="hidden" name="token" value="'.$esc(newToken()).'">';
	print '<input type="hidden" name="urlfrom" value="'.$esc($returnPath.'?misedit='.$section).'">';
	print '<button class="button small" type="submit">'.$esc($label).' · Reconnexion</button></form>';
};
if ($locked) {
	if (!$returnPath) {
		print '<p class="warning">Une nouvelle connexion Dolibarr est nécessaire. La déconnexion automatique est indisponible avec cette configuration.</p>';
	} else {
		print '<p class="warning">Enregistrez vos travaux avant de continuer. Les boutons marqués « Reconnexion » ferment votre session Dolibarr dans tous les onglets. Une fois reconnecté, vous aurez 5 minutes pour modifier les réglages S/MIME.</p>';
		if (!empty($_SESSION['urlfrom']) || getDolGlobalString('MAIN_LOGOUT_GOTO_URL') || getDolUserString('MAIN_LANDING_PAGE', getDolGlobalString('MAIN_LANDING_PAGE'))) {
			print '<p>Dolibarr impose une redirection. Si nécessaire, revenez dans Configuration → E-mails → Images et signatures S/MIME.</p>';
		}
	}
}
$refusal = Policy::refusal((int) $conf->entity);
if ($refusal) {
	print '<p class="warning">Dernier envoi bloqué le '.$esc(dol_print_date($refusal, 'dayhour')).'. Consultez le journal MailInlineSign.</p>';
}
if ($settings->vault->legacy) {
	print '<p class="error">Coffre 0.2.0 détecté. Les envois standard restent bloqués jusqu’à la migration. Sauvegardez le coffre puis vérifiez les diagnostics.</p>';
	if ($edit && $settings->manage && $settings->delegate) {
		$begin('migrate');
		$end('Migrer le coffre 0.2.0');
	} elseif ($settings->manage && $settings->delegate) {
		$reconnect('Migrer le coffre', 'manage');
	}
	return;
}
foreach ($settings->required as $address) {
	if (empty($settings->profiles[$address]['active'])) {
		print '<p class="error">'.$esc($address).' · Signature obligatoire manquante. Envois bloqués.</p>';
	}
}
foreach ($settings->profiles as $from => $entry) {
	$required = in_array($from, $settings->required, true);
	$active = $entry['active'];
	$profile = substr(hash('sha256', $from), 0, 12);
	print '<h3 id="mis-profile'.$profile.'">'.$esc($from).' · '.($active ? 'Signature activée' : 'Signature désactivée').($required ? ' · Obligatoire' : '').'</h3>';
	$names = array_map(static fn ($id) => $settings->people[$id] ?? 'Compte indisponible', $entry['users']);
	print '<p>Signataires autorisés · '.$esc(implode(', ', $names) ?: 'Aucun').'</p>';
	if (!empty($entry['legacy'])) {
		print '<p>Profil géré sur le serveur. Contrôle du certificat à l’envoi.</p>';
		continue;
	}
	if ($settings->manage && $settings->delegate) {
		$sharedLabel = $settings->vault->smtpSettings('smtp:0:'.$from) ? 'Compte SMTP partagé actif' : 'Configurer le SMTP partagé';
		print '<p><a href="'.$esc($smtpPage.'?shared='.hash('sha256', $from)).'">'.$sharedLabel.'</a></p>';
	}
	$days = Policy::deadline($entry['expires']);
	$status = $days === null ? 'Valable jusqu’au ' : ($days === 0 ? 'Expiré le ' : 'Alerte à '.$days.' jours · Échéance le ');
	print '<p class="'.($days === null ? '' : ($days <= 7 ? 'error' : 'warning')).'">'.$status.$esc(dol_print_date($entry['expires'], 'dayhour')).'</p>';
	print '<p>Autorité · '.$esc($entry['issuer']).'<br>SHA-256 · <code>'.$esc($entry['fingerprint']).'</code></p>';
	if ($settings->secure && $days !== 0 && Policy::allowed('sign') && in_array((int) $user->id, $entry['users'], true)) {
		require_once __DIR__.'/../src/TestMail.php';
		try {
			$approval = TestMail::confirmation($settings->vault, $from, (string) $user->email);
			$begin('test', $from);
			if ($approval !== '') {
				print '<p class="warning"><label><input type="checkbox" required name="mis_copies" value="'.$esc($approval).'"> J’accepte que les copies cachées automatiques reçoivent aussi ce test signé.</label></p>';
			}
			$end('M’envoyer un test signé à '.$user->email);
		} catch (DomainException $e) {
			print '<p class="warning">Vérifiez les adresses de copie automatique avant le test.</p>';
		}
	}
	$label = $days === null ? 'Modifier le certificat' : 'Renouveler le certificat';
	if ($locked && $settings->manage) {
		$reconnect($label, 'renew'.$profile);
	}
	if ($edit && $settings->manage) {
		print '<details id="mis-renew'.$profile.'"'.($target === 'renew'.$profile ? ' open' : '').'><summary>'.$label.'</summary>';
		$upload($from);
		print '</details>';
	}
	if ($locked && $settings->delegate) {
		$reconnect('Gérer les signataires', 'delegate'.$profile);
	}
	if ($edit && $settings->delegate) {
		$people = $settings->people;
		if (!in_array((int) $user->id, $entry['users'], true)) {
			unset($people[$user->id]);
		}
		print '<details id="mis-delegate'.$profile.'"'.($target === 'delegate'.$profile ? ' open' : '').'><summary>Gérer les signataires</summary>';
		print '<p>Chaque signataire doit disposer du droit de signature dans Dolibarr.</p>';
		if (!in_array((int) $user->id, $entry['users'], true)) {
			print in_array($from, $selfAddresses, true)
				? '<p>Pour vous ajouter, ouvrez « '.$label.' », joignez votre fichier et cochez « M’autoriser à signer avec ce certificat ».</p>'
				: '<p>Un autre administrateur autorisé peut vous ajouter à cette adresse.</p>';
		}
		$begin('delegate', $from);
		print Form::multiselectarray(Settings::signerField($from), $people, $entry['users'], 0, 0, 'minwidth250');
		$end('Enregistrer les signataires');
		print '</details>';
	}
	if ($edit && $settings->manage) {
		if ((!$active && $entry['users']) || ($active && !$required)) {
			$begin('toggle', $from);
			$end($active ? 'Désactiver' : 'Activer', $active ? 'Les prochains courriels partiront sans signature.' : 'Bloquer tout envoi standard impossible à signer.');
		}
		if (!$active && !$required) {
			$begin('delete', $from);
			$end('Retirer', 'Je confirme le retrait de ce certificat.');
		}
	}
	print '<hr>';
}
if ($edit && $settings->manage) {
	print '<details id="mis-new"'.(!$settings->profiles || $target === 'new' ? ' open' : '').'><summary>Ajouter un certificat</summary>';
	$upload('');
	print '</details>';
	if ($settings->vault->hasEntries()) {
		print '<details><summary>Maintenance du coffre</summary>';
		$begin('rotate');
		$end('Renouveler les clés de protection', 'Je dispose d’une sauvegarde complète.');
		print '</details>';
	}
} elseif ($locked && $settings->manage) {
	$reconnect('Ajouter un certificat', 'new');
}

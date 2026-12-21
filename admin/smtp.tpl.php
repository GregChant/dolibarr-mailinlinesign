<?php
use MailInlineSign\Settings;
use MailInlineSign\Policy;

if (!defined('DOL_DOCUMENT_ROOT')) {
	exit;
}
$esc = static fn ($value) => dol_escape_htmltag((string) $value);
if ($shared) {
	print '<p><a href="'.$esc(dol_buildpath('/mailinlinesign/admin/setup.php', 1)).'">Retour aux signatures S/MIME</a></p>';
}
print '<h3>'.$esc($from ?: 'Adresse e-mail absente de la fiche').'</h3>';
if (!$editable) {
	$return = Settings::returnPath($base);
	if (!isHTTPS()) {
		print '<p class="warning">Ouvrez cette page en HTTPS.</p>';
	} elseif ($return) {
		print '<p>Enregistrez vos travaux. Cette action ferme votre session dans tous les onglets. Vous aurez cinq minutes après la reconnexion.</p>';
		print '<form method="post" action="'.$esc(DOL_URL_ROOT.'/user/logout.php').'">';
		print '<input type="hidden" name="token" value="'.$esc(newToken()).'">';
		print '<input type="hidden" name="urlfrom" value="'.$esc($return.$query).'">';
		print '<button class="button" type="submit">Modifier le compte SMTP · Reconnexion</button></form>';
	} else {
		print '<p class="warning">Une nouvelle connexion est nécessaire.</p>';
	}
	return;
}
if (!$ready) {
	return;
}
$mode = $current['mode'] ?? 'credentials';
$server = $mode === 'custom' ? $current : $defaults;
$begin = static function () use ($url, $revision, $esc): void {
	print '<form method="post" action="'.$esc($url).'" autocomplete="off">';
	print '<input type="hidden" name="token" value="'.$esc(newToken()).'">';
	print '<input type="hidden" name="revision" value="'.$esc($revision).'">';
};
$label = !$current ? 'Réglages de Dolibarr' : ($mode === 'custom' ? 'Serveur personnalisé' : 'Serveur Dolibarr et identifiants personnalisés');
print '<p>Configuration enregistrée · <strong>'.$label.'</strong></p>';
if ($shared) {
	print '<p>Ce compte est prioritaire pour cette adresse. Seuls les signataires autorisés pourront l’utiliser, même si la signature est désactivée.</p>';
} elseif ($vault->smtpSettings('smtp:0:'.$from)) {
	print '<p class="warning">Le compte partagé de cette adresse est prioritaire sur ce compte personnel.</p>';
} else {
	print '<p>Ce compte concerne uniquement les courriels standard envoyés par cet utilisateur depuis cette adresse. Le droit de signature du module est requis.</p>';
}
if ($current && ($current['from'] !== $from || ($mode === 'credentials' && $current['host'] !== $defaults['host']))) {
	print '<p class="warning">L’adresse ou le serveur a changé. Les envois sont bloqués jusqu’à la mise à jour ou la suppression du compte.</p>';
}
if (filter_var($from, FILTER_VALIDATE_EMAIL)) {
	$begin();
	print '<p>Serveur Dolibarr · <strong>'.$esc($defaults['host']).' · '.$esc($defaults['port']).' · '.$esc(strtoupper($defaults['security']) ?: 'sans chiffrement').'</strong></p>';
	print '<p><label><input type="radio" name="mode" value="credentials"'.($mode === 'credentials' ? ' checked' : '').'> Utiliser le serveur Dolibarr avec mes identifiants</label></p>';
	print '<p><label><input type="radio" name="mode" value="custom"'.($mode === 'custom' ? ' checked' : '').'> Personnaliser le serveur pour ce compte</label></p>';
	print '<details'.($mode === 'custom' ? ' open' : '').'><summary>Paramètres du serveur personnalisé</summary>';
	print '<p>Ces valeurs sont utilisées uniquement si vous sélectionnez « Personnaliser le serveur ».</p>';
	print '<label>Serveur <input type="text" name="host" maxlength="253" value="'.$esc($server['host']).'"></label> ';
	print '<label>Port <input class="width75" type="number" name="port" value="'.$esc($server['port']).'"></label> ';
	print '<label>Chiffrement <select name="security">';
	foreach (['starttls'=>'STARTTLS', 'tls'=>'SSL/TLS'] as $value => $text) {
		print '<option value="'.$value.'"'.($value === $server['security'] ? ' selected' : '').'>'.$text.'</option>';
	}
	print '</select></label><p>Ports acceptés · 587, 465 et 2525. Utilisez un serveur public avec un certificat valide.</p></details>';
	print '<p><label>Identifiant SMTP <input class="minwidth250" type="text" name="login" required maxlength="254" value="'.$esc($current['login'] ?? $from).'"></label></p>';
	print '<fieldset><legend>Copies cachées et retours d’erreur</legend>';
	print '<p>Dolibarr conserve les copies manuelles et automatiques. Les options suivantes s’ajoutent pour ce compte.</p>';
	print '<p><label><input type="checkbox" name="mis_self_copy" value="1"'.(!empty($current['copySelf']) ? ' checked' : '').'> Envoyer une copie cachée à l’utilisateur qui envoie le message</label></p>';
	if (Policy::allowed('certificates')) {
		$bounceMode = $current['bounceMode'] ?? 'sender';
		$inherited = getDolGlobalString('MAIN_MAIL_ERRORS_TO') ?: $from;
		print '<p><label>Copie cachée supplémentaire <input type="email" maxlength="254" name="mis_bcc" value="'.$esc($current['bcc'] ?? '').'"></label></p>';
		print '<p><label>Retour des erreurs SMTP <select name="mis_bounce_mode">';
		foreach (['sender'=>'Expéditeur', 'inherit'=>'Réglage Dolibarr · '.$inherited, 'custom'=>'Adresse personnalisée'] as $key => $label) {
			print '<option value="'.$key.'"'.($bounceMode === $key ? ' selected' : '').'>'.$esc($label).'</option>';
		}
		print '</select></label></p>';
		print '<p><label>Adresse de retour en mode personnalisé <input type="email" maxlength="254" name="mis_bounce" value="'.$esc($bounceMode === 'custom' ? $current['bounce'] : '').'"></label></p>';
		print '<p>Utilisez une boîte autorisée par votre relais. Le test vérifie l’acceptation de l’adresse différente avec MAIL FROM, sans destinataire. Vérifiez le Return-Path à réception.</p>';
		if ($bounceMode === 'inherit' && $inherited !== $current['bounce']) {
			print '<p class="warning">L’adresse de retour a changé. Testez et enregistrez à nouveau ce compte pour reprendre les envois.</p>';
		}
	} else {
		print '<p>Seul un administrateur peut définir une autre adresse de copie ou de retour.</p>';
	}
	print '</fieldset>';
	print '<p><label>Mot de passe SMTP <input type="password" name="mis_smtp_password" required autocomplete="new-password"></label></p>';
	print '<p>Utilisez le mot de passe de la boîte mail. Chaque enregistrement vérifie la connexion sans envoyer de courriel.</p>';
	print '<button class="button" type="submit" name="operation" value="test">Tester la connexion</button> ';
	print '<button class="button" type="submit" name="operation" value="save">Tester et enregistrer</button></form>';
}
if ($current && (Policy::allowed('certificates') || (empty($current['bcc']) && ($current['bounceMode'] ?? 'sender') === 'sender'))) {
	print '<hr>';
	$begin();
	print '<label><input type="checkbox" name="confirm" value="1" required> Supprimer les identifiants enregistrés pour ce compte.</label> ';
	print '<button class="button" type="submit" name="operation" value="reset">Retirer la personnalisation</button></form>';
}

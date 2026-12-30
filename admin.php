<?php
/**
 * Page de configuration du module Application d'authentification
 * Incluse par admin/controleurs/admin_module_config.php (accès déjà limité aux administrateurs généraux)
 * Remplit $d['moduleContenu'] et $trad['TitrePage']. Page de contrôle : aucun réglage propre au module.
 */
if (!function_exists('grr_sql_query') || !isset($d))
	exit;

include_once __DIR__."/authenticator.class.php";

$trad['TitrePage'] = "Application d'authentification";

// Identifiants et noms sont enregistrés déjà encodés : décodés avant d'être échappés
$authH = function ($s){ return htmlspecialchars(SecuChaine::DecodeInput((string)$s), ENT_QUOTES, 'UTF-8'); };

$html = "<h4>État</h4><ul>";
if (\Devome\Grr\Service\DoubleAuth::mode() === \Devome\Grr\Service\DoubleAuth::MODE_DESACTIVE)
	$html .= "<li><i class='fa-solid fa-xmark text-danger'></i> La double authentification est désactivée dans GRR : le module n'a aucun effet. <a href='?p=admin_page_connexion'>L'activer dans « Page de connexion »</a></li>";
else
	$html .= "<li><i class='fa-solid fa-check text-success'></i> La double authentification est active dans GRR. <a href='?p=admin_page_connexion'>Modifier</a></li>";
if (SecuCrypto::CleValide())
	$html .= "<li><i class='fa-solid fa-check text-success'></i> La clé de chiffrement est définie. Ne modifiez pas <code>\$gx_cleSecrete</code> : les applications enregistrées ne fonctionneraient plus.</li>";
else
	$html .= "<li><i class='fa-solid fa-xmark text-danger'></i> La clé de chiffrement <code>\$gx_cleSecrete</code> manque ou est inutilisable (32 caractères minimum, dans <code>personnalisation/connect.inc.php</code>) : les utilisateurs ne peuvent pas configurer d'application.</li>";
$html .= "<li>Heure du serveur : <b>".date('d/m/Y H:i:s')."</b>. Avec plus de 30 secondes d'écart avec l'heure réelle, les codes sont refusés.</li></ul>";

$html .= "<p>Chaque utilisateur configure son application dans <i>Mon compte &gt; Double authentification</i>. En cas de perte du téléphone et des codes de secours, réinitialisez la double authentification depuis la fiche de l'utilisateur.</p>";

$html .= "<h4>Comptes ayant configuré une application</h4>";
$res = grr_sql_query("SELECT u.login, u.nom, u.prenom, a.date_activation, a.date_utilisation, a.secours, u.double_auth
	FROM ".TABLE_PREFIX.AuthenticatorGrr::TABLE." a INNER JOIN ".TABLE_PREFIX."_utilisateurs u ON u.login = a.login ORDER BY u.nom, u.prenom");
if (!$res || grr_sql_count($res) == 0)
	$html .= "<p>Aucun pour le moment.</p>";
else {
	$html .= "<table class='table table-striped table-sm'><thead><tr><th>Utilisateur</th><th>Activée le</th><th>Dernière utilisation</th><th>Codes de secours restants</th><th>Méthode en service</th></tr></thead><tbody>";
	for ($i = 0; ($row = grr_sql_row($res, $i)); $i++){
		$secours = json_decode((string)$row[5], true);
		$html .= "<tr><td><a href='?p=admin_user_modify&amp;p_user_login=".rawurlencode($row[0])."'>".$authH($row[1].' '.$row[2])." (".$authH($row[0]).")</a></td>";
		$html .= "<td>".date('d/m/Y H:i', (int)$row[3])."</td><td>".($row[4] > 0 ? date('d/m/Y H:i', (int)$row[4]) : '-')."</td>";
		$html .= "<td>".(is_array($secours) ? count($secours) : 0)."</td><td>".($row[6] === AuthenticatorGrr::METHODE ? 'Oui' : 'Non')."</td></tr>";
	}
	$html .= "</tbody></table>";
}

$d['moduleContenu'] = $html;
?>

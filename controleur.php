<?php
// Inclus par Hook::Appel() : $identifiant_hook et $CtnHook sont définis par l'appelant
// Contrat des points d'accroche hookDoubleAuth* : voir src/Devome/Grr/Service/DoubleAuth.php
if (!function_exists('grr_sql_query'))
	exit;

if (in_array($identifiant_hook, array('hookDoubleAuthMethodes', 'hookDoubleAuthVerifier', 'hookDoubleAuthReinitialiser', 'hookDoubleAuthCompte', 'hookTachesAuto'), true)){

	global $hookDoubleAuth;
	include_once __DIR__."/authenticator.class.php";

	if ($identifiant_hook == 'hookDoubleAuthMethodes')
		$hookDoubleAuth['methodes'][AuthenticatorGrr::METHODE] = array(
			'libelle' => "Application d'authentification",
			'consigne' => "Ouvrez votre application d'authentification et saisissez le code à 6 chiffres affiché pour ce site. Sans votre téléphone, saisissez un de vos codes de secours à 10 chiffres.",
			'configuree' => AuthenticatorGrr::Configure($hookDoubleAuth['login']),
		);
	elseif ($identifiant_hook == 'hookDoubleAuthVerifier'){
		if ($hookDoubleAuth['methode'] === AuthenticatorGrr::METHODE && AuthenticatorGrr::Verifier($hookDoubleAuth['login'], $hookDoubleAuth['code']))
			$hookDoubleAuth['valide'] = true;
	}
	elseif ($identifiant_hook == 'hookDoubleAuthReinitialiser')
		AuthenticatorGrr::Supprimer($hookDoubleAuth['login']);
	elseif ($identifiant_hook == 'hookDoubleAuthCompte')
		$CtnHook['hookDoubleAuthCompte'] .= AuthenticatorGrr::PageCompte((string)getUserName());
	else // hookTachesAuto : un identifiant supprimé puis recréé ne doit pas hériter de l'application de l'ancien compte
		AuthenticatorGrr::PurgerComptesSupprimes();

}

?>

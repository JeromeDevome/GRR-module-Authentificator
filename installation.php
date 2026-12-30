<?php

class Module{


	public static function Installation($nom, $versionBDD) {

		// Une ligne par compte ayant terminé l'activation
		// secret : clé TOTP chiffrée (SecuCrypto) ; dernier_pas : dernière période de 30 s acceptée (un code ne sert qu'une fois)
		// secours : codes de secours restants, hachés (JSON)
		$sql = "CREATE TABLE IF NOT EXISTS ".TABLE_PREFIX."_y_authenticator (
				login varchar(190) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci NOT NULL,
				secret varchar(255) NOT NULL,
				dernier_pas int(11) NOT NULL DEFAULT 0,
				secours text NOT NULL,
				date_activation int(11) NOT NULL DEFAULT 0,
				date_utilisation int(11) NOT NULL DEFAULT 0,
				PRIMARY KEY (login)
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci";
		if (grr_sql_command($sql) < 0)
			fatal_error(1, "<p>" . grr_sql_error());

		$sql = "INSERT INTO ".TABLE_PREFIX."_modulesext SET nom = ?, actif = '0', version = ?";
		if (grr_sql_command($sql, "si", [(string)$nom, intval($versionBDD)]) < 0)
			fatal_error(1, "<p>" . grr_sql_error());

	}

	public static function MiseAJours() {


	}


}


?>

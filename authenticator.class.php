<?php
/**
 * Double authentification par application (TOTP, RFC 6238 : SHA-1, 6 chiffres, 30 secondes)
 * et codes de secours à 10 chiffres, à usage unique.
 */
use Devome\Grr\Service\DoubleAuth;

class AuthenticatorGrr{

	const METHODE = 'authenticator';
	const TABLE = '_y_authenticator';
	const PERIODE = 30;
	const TOLERANCE = 1; // périodes acceptées avant et après l'heure du serveur
	const NB_SECOURS = 10;
	const SESSION = 'grr_authenticator_activation';
	const DUREE_ACTIVATION = 900; // secondes pour terminer l'activation
	const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	/* ---------- Données du compte ---------- */

	/* array('secret' (clé binaire), 'secours' (hachages restants), 'secours_json', 'date_activation', 'date_utilisation'), ou null */
	public static function Lire($login){
		$res = grr_sql_query("SELECT secret, secours, date_activation, date_utilisation FROM ".TABLE_PREFIX.self::TABLE." WHERE login = ?", "s", [(string)$login]);
		$row = ($res && grr_sql_count($res) == 1) ? grr_sql_row($res, 0) : null;
		if (!$row)
			return null;
		$secret = SecuCrypto::Dechiffre($row[0]);
		if ($secret === false || $secret === ''){
			// Clé $gx_cleSecrete modifiée : l'application est considérée comme non activée, GRR se replie sur le mail
			error_log("GRR devome__authenticator : secret illisible pour un compte (\$gx_cleSecrete modifiée ?)");
			return null;
		}
		$secours = json_decode((string)$row[1], true);
		return array('secret' => self::Base32Decode($secret), 'secours' => is_array($secours) ? $secours : array(), 'secours_json' => (string)$row[1],
			'date_activation' => (int)$row[2], 'date_utilisation' => (int)$row[3]);
	}

	public static function Configure($login){
		return self::Lire($login) !== null;
	}

	public static function Supprimer($login){
		return grr_sql_command("DELETE FROM ".TABLE_PREFIX.self::TABLE." WHERE login = ?", "s", [(string)$login]) >= 0;
	}

	public static function PurgerComptesSupprimes(){
		grr_sql_command("DELETE FROM ".TABLE_PREFIX.self::TABLE." WHERE login NOT IN (SELECT login FROM ".TABLE_PREFIX."_utilisateurs)");
	}

	/* ---------- Vérification ---------- */

	/* Les limites d'essais sont appliquées par GRR (DoubleAuth::verifier) avant cet appel */
	public static function Verifier($login, $code){
		$code = preg_replace('/[\s-]+/', '', (string)$code);
		if (preg_match('/^[0-9]{6}$/', $code))
			return self::VerifierApplication($login, $code);
		if (preg_match('/^[0-9]{10}$/', $code))
			return self::VerifierSecours($login, $code);
		return false;
	}

	private static function VerifierApplication($login, $code){
		$compte = self::Lire($login);
		$pas = $compte === null ? null : self::PasValide($compte['secret'], $code);
		if ($pas === null)
			return false;
		// Un code déjà utilisé, ou plus ancien que le dernier accepté, est refusé, même pour deux requêtes simultanées
		return grr_sql_command("UPDATE ".TABLE_PREFIX.self::TABLE." SET dernier_pas = ?, date_utilisation = ? WHERE login = ? AND dernier_pas < ?",
			"iisi", [$pas, time(), (string)$login, $pas]) === 1;
	}

	private static function VerifierSecours($login, $code){
		$compte = self::Lire($login);
		if ($compte === null)
			return false;
		foreach ($compte['secours'] as $i => $hachage){
			if (!password_verify($code, (string)$hachage))
				continue;
			$restants = $compte['secours'];
			unset($restants[$i]);
			// Comparaison avec la valeur lue : une seule requête peut consommer le code
			return grr_sql_command("UPDATE ".TABLE_PREFIX.self::TABLE." SET secours = ?, date_utilisation = ? WHERE login = ? AND secours = ?",
				"siss", [json_encode(array_values($restants)), time(), (string)$login, $compte['secours_json']]) === 1;
		}
		return false;
	}

	/* Période correspondant au code, ou null */
	public static function PasValide($secret, $code, $maintenant = null){
		$actuel = intdiv($maintenant === null ? time() : $maintenant, self::PERIODE);
		$trouve = null;
		for ($pas = $actuel - self::TOLERANCE; $pas <= $actuel + self::TOLERANCE; $pas++)
			if (hash_equals(self::Code($secret, $pas), (string)$code))
				$trouve = $pas;
		return $trouve;
	}

	public static function Code($secret, $pas){
		$h = hash_hmac('sha1', pack('J', $pas), $secret, true);
		$position = ord($h[19]) & 15;
		$valeur = unpack('N', substr($h, $position, 4))[1] & 0x7FFFFFFF;
		return str_pad((string)($valeur % 1000000), 6, '0', STR_PAD_LEFT);
	}

	/* ---------- Clé et codes de secours ---------- */

	public static function Base32($binaire){
		$bits = '';
		foreach (str_split($binaire) as $c)
			$bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
		$texte = '';
		foreach (str_split($bits, 5) as $groupe)
			$texte .= self::ALPHABET[bindec(str_pad($groupe, 5, '0'))];
		return $texte;
	}

	public static function Base32Decode($texte){
		$bits = '';
		foreach (str_split($texte) as $c)
			$bits .= str_pad(decbin((int)strpos(self::ALPHABET, $c)), 5, '0', STR_PAD_LEFT);
		$binaire = '';
		foreach (str_split($bits, 8) as $octet)
			if (strlen($octet) == 8)
				$binaire .= chr(bindec($octet));
		return $binaire;
	}

	/* Codes en clair (affichés une seule fois) */
	private static function NouveauxCodesSecours(){
		$codes = array();
		while (count($codes) < self::NB_SECOURS)
			$codes[str_pad((string)random_int(0, 9999999999), 10, '0', STR_PAD_LEFT)] = true;
		return array_map('strval', array_keys($codes));
	}

	private static function HacherCodes($codes){
		return json_encode(array_map(function ($code){ return password_hash($code, PASSWORD_DEFAULT); }, $codes));
	}

	/* Adresse lue par l'application dans le QR code */
	public static function Adresse($login, $base32){
		$site = trim(str_replace(':', ' ', strip_tags(SecuChaine::DecodeInput((string)Settings::get('title_home_page')))));
		$site = $site === '' ? 'GRR' : mb_substr($site, 0, 30);
		return 'otpauth://totp/'.rawurlencode($site).':'.rawurlencode(SecuChaine::DecodeInput($login)).'?secret='.$base32.'&issuer='.rawurlencode($site).'&algorithm=SHA1&digits=6&period='.self::PERIODE;
	}

	/* ---------- Page « Double authentification » du compte ---------- */

	private static function H($texte){
		return htmlspecialchars((string)$texte, ENT_QUOTES, 'UTF-8');
	}

	private static function Alerte($type, $texte){
		return "<div class='alert alert-".$type."' role='alert'>".self::H($texte)."</div>";
	}

	private static function Formulaire($action, $contenu, $confirmation = ''){
		return "<form method='post' action='./account?pc=doubleauth' autocomplete='off' style='margin-bottom: 10px;'"
			.($confirmation !== '' ? " onsubmit=\"return confirm('".self::H(addslashes($confirmation))."');\"" : '').">".SecuCsrf::Champ()
			."<input type='hidden' name='authenticator_action' value='".$action."'>".$contenu."</form>";
	}

	public static function PageCompte($login){
		include_once __DIR__."/qrcode.class.php";
		$utilisateur = $login === '' ? null : DoubleAuth::utilisateur($login);
		if ($utilisateur === null)
			return '';
		$login = $utilisateur['login'];
		$html = "<hr><h4>Application d'authentification</h4>";

		$codes = array();
		$action = isset($_POST['authenticator_action']) && is_string($_POST['authenticator_action']) ? $_POST['authenticator_action'] : '';
		if ($action !== ''){
			if (!SecuCsrf::Valide())
				$html .= self::Alerte('danger', "Le formulaire a expiré, merci de recommencer.");
			elseif ($action === 'preparer')
				$html .= self::Preparer($login);
			elseif ($action === 'confirmer')
				$html .= self::Confirmer($login, $codes);
			elseif ($action === 'annuler')
				unset($_SESSION[self::SESSION]);
			elseif ($action === 'codes')
				$html .= self::RenouvelerCodes($login, $codes);
			elseif ($action === 'supprimer')
				$html .= self::Retirer($utilisateur);
		}
		if ($codes)
			$html .= self::AfficherCodes($codes);

		$compte = self::Lire($login);
		if ($compte !== null){
			unset($_SESSION[self::SESSION]);
			$restants = count($compte['secours']);
			$html .= "<p><i class='fa-solid fa-check text-success'></i> Application enregistrée le ".date('d/m/Y', $compte['date_activation']).". Codes de secours restants : <b>".$restants."</b>.</p>";
			if ($restants <= 2)
				$html .= self::Alerte('warning', "Il vous reste peu de codes de secours : pensez à en créer de nouveaux.");
			$html .= self::Formulaire('codes', "<button class='btn btn-default' type='submit'>Créer de nouveaux codes de secours</button>", "Les codes de secours actuels ne fonctionneront plus. Continuer ?");
			$html .= self::Formulaire('supprimer', "<button class='btn btn-danger' type='submit'>Retirer cette application</button>", "Retirer cette application de votre compte ?");
			return $html;
		}

		$enCours = self::ActivationEnCours($login);
		if ($enCours === null){
			$html .= "<p>Installez sur votre téléphone une application comme Google Authenticator, Microsoft Authenticator ou FreeOTP : elle affichera un code à saisir à la connexion, même sans réseau.</p>";
			if (!SecuCrypto::CleValide())
				return $html.self::Alerte('warning', "Cette méthode n'est pas disponible pour le moment. Contactez l'administrateur.");
			return $html.self::Formulaire('preparer', "<button class='btn btn-primary' type='submit'>Configurer une application</button>");
		}

		$html .= "<ol><li>Dans l'application, ajoutez un compte et scannez ce QR code :<br>".AuthenticatorQrCode::Svg(self::Adresse($login, $enCours))."<br>"
			."Si vous ne pouvez pas le scanner, saisissez cette clé (type : basée sur l'heure) :<br><code>".self::H(trim(chunk_split($enCours, 4, ' ')))."</code></li>"
			."<li>Saisissez le code à 6 chiffres affiché par l'application :</li></ol>";
		$html .= self::Formulaire('confirmer', "<div class='mb-3'><label for='authenticator_code'>Code de vérification</label>"
			."<input class='form-control' style='max-width: 200px;' type='text' id='authenticator_code' name='authenticator_code' maxlength='10' inputmode='numeric' autocomplete='one-time-code' required></div>"
			."<button class='btn btn-primary' type='submit'>Activer</button>");
		$html .= self::Formulaire('annuler', "<button class='btn btn-default' type='submit'>Annuler</button>");
		return $html;
	}

	/* Clé (base32) de l'activation en cours pour ce compte, ou null */
	private static function ActivationEnCours($login){
		$enCours = isset($_SESSION[self::SESSION]) ? $_SESSION[self::SESSION] : null;
		if (!is_array($enCours) || $enCours['login'] !== $login || $enCours['date'] < time() - self::DUREE_ACTIVATION)
			return null;
		$secret = SecuCrypto::Dechiffre($enCours['secret']);
		return $secret === false ? null : $secret;
	}

	private static function Preparer($login){
		// Une application déjà enregistrée doit d'abord être retirée ; sans clé de chiffrement, rien n'est enregistré
		if (self::Configure($login) || !SecuCrypto::CleValide())
			return '';
		$_SESSION[self::SESSION] = array('login' => $login, 'secret' => SecuCrypto::Chiffre(self::Base32(random_bytes(20))), 'date' => time());
		return '';
	}

	private static function Confirmer($login, &$codes){
		$base32 = self::ActivationEnCours($login);
		if ($base32 === null)
			return self::Alerte('danger', "La configuration a expiré, merci de recommencer.");
		$code = isset($_POST['authenticator_code']) && is_string($_POST['authenticator_code']) ? preg_replace('/\s+/', '', $_POST['authenticator_code']) : '';
		$pas = self::PasValide(self::Base32Decode($base32), $code);
		if ($pas === null)
			return self::Alerte('danger', "Code incorrect. Vérifiez que l'heure de votre téléphone est réglée automatiquement.");

		$secret = SecuCrypto::Chiffre($base32);
		$nouveaux = self::NouveauxCodesSecours();
		if (!SecuCrypto::EstChiffre($secret)
			|| grr_sql_command("REPLACE INTO ".TABLE_PREFIX.self::TABLE." (login, secret, dernier_pas, secours, date_activation, date_utilisation) VALUES (?, ?, ?, ?, ?, 0)",
				"ssisi", [$login, $secret, $pas, self::HacherCodes($nouveaux), time()]) < 1)
			return self::Alerte('danger', "Erreur lors de l'enregistrement.");
		unset($_SESSION[self::SESSION]);
		if (!DoubleAuth::definirMethode($login, self::METHODE)){
			self::Supprimer($login);
			return self::Alerte('danger', "Erreur lors de l'enregistrement.");
		}
		$codes = $nouveaux;
		return self::Alerte('success', "Application activée : son code sera demandé à la connexion.");
	}

	private static function RenouvelerCodes($login, &$codes){
		$nouveaux = self::NouveauxCodesSecours();
		if (grr_sql_command("UPDATE ".TABLE_PREFIX.self::TABLE." SET secours = ? WHERE login = ?", "ss", [self::HacherCodes($nouveaux), $login]) !== 1)
			return self::Alerte('danger', "Erreur lors de l'enregistrement.");
		$codes = $nouveaux;
		return '';
	}

	private static function Retirer($utilisateur){
		$methodes = DoubleAuth::methodes($utilisateur);
		unset($methodes[self::METHODE]);
		// Double authentification obligatoire et aucune autre méthode : le compte ne pourrait plus se connecter
		if (DoubleAuth::obligatoire($utilisateur['statut']) && DoubleAuth::methodeActive($utilisateur, $methodes) === null)
			return self::Alerte('danger', "La double authentification est obligatoire et vous n'avez pas d'autre méthode disponible : l'application ne peut pas être retirée.");
		if (!self::Supprimer($utilisateur['login']))
			return self::Alerte('danger', "Erreur lors de l'enregistrement.");
		if ($utilisateur['double_auth'] === self::METHODE)
			DoubleAuth::definirMethode($utilisateur['login'], '');
		return self::Alerte('success', "Application retirée. Supprimez aussi ce compte dans l'application de votre téléphone.");
	}

	private static function AfficherCodes($codes){
		$html = "<div class='alert alert-warning' role='alert'><p><b>Vos codes de secours</b></p>"
			."<p>Notez-les ou imprimez-les, et gardez-les ailleurs que sur votre téléphone : <b>ils ne seront plus jamais affichés</b>. Chacun remplace une seule fois le code de l'application.</p><ul>";
		foreach ($codes as $code)
			$html .= "<li><code>".substr($code, 0, 5)." ".substr($code, 5)."</code></li>";
		return $html."</ul></div>";
	}
}

?>

<?php
/**
 * Générateur de QR code (ISO/IEC 18004) sans dépendance : mode octet, correction d'erreur M, versions 1 à 20 (666 octets).
 * Le QR code contient la clé secrète : il est dessiné sur le serveur de GRR et n'est jamais confié à un service externe.
 */
class AuthenticatorQrCode{

	const VERSION_MAX = 20;
	// Niveau M, index = version
	const CORRECTION_PAR_BLOC = array(0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26);
	const NB_BLOCS = array(0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16);

	private $version;
	private $taille;
	private $modules = array();   // [y][x] => 0|1
	private $reserves = array();  // [y][x] => true : motifs fixes, ni données ni masque

	/* Dessin SVG, marge blanche de 4 modules comprise ; '' si le texte est trop long */
	public static function Svg($texte, $pixels = 220){
		$matrice = self::Matrice($texte);
		if ($matrice === null)
			return '';
		$cote = count($matrice) + 8;
		$trace = '';
		foreach ($matrice as $y => $ligne)
			foreach ($ligne as $x => $noir)
				if ($noir)
					$trace .= 'M'.($x + 4).' '.($y + 4).'h1v1h-1z';
		return '<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-label="QR code" width="'.(int)$pixels.'" height="'.(int)$pixels.'" viewBox="0 0 '.$cote.' '.$cote.'" shape-rendering="crispEdges">'
			.'<rect width="'.$cote.'" height="'.$cote.'" fill="#ffffff"/><path d="'.$trace.'" fill="#000000"/></svg>';
	}

	/* Lignes de 0 et de 1, ou null si le texte est trop long */
	public static function Matrice($texte){
		for ($version = 1; $version <= self::VERSION_MAX; $version++)
			if (4 + self::BitsLongueur($version) + 8 * strlen($texte) <= 8 * self::OctetsDonnees($version))
				return (new self($version, $texte))->modules;
		return null;
	}

	private static function BitsLongueur($version){
		return $version < 10 ? 8 : 16;
	}

	private static function OctetsTotal($version){
		$bits = (16 * $version + 128) * $version + 64;
		if ($version >= 2){
			$n = intdiv($version, 7) + 2;
			$bits -= (25 * $n - 10) * $n - 55;
			if ($version >= 7)
				$bits -= 36;
		}
		return intdiv($bits, 8);
	}

	private static function OctetsDonnees($version){
		return self::OctetsTotal($version) - self::CORRECTION_PAR_BLOC[$version] * self::NB_BLOCS[$version];
	}

	private function __construct($version, $texte){
		$this->version = $version;
		$this->taille = 17 + 4 * $version;
		$this->modules = array_fill(0, $this->taille, array_fill(0, $this->taille, 0));
		$this->MotifsFixes();
		$this->Placer($this->Entrelacer($this->Encoder($texte)));

		// Masque donnant la lecture la plus facile
		$sansMasque = $this->modules;
		$meilleur = null;
		$penaliteMin = PHP_INT_MAX;
		for ($masque = 0; $masque < 8; $masque++){
			$this->modules = $sansMasque;
			$this->Masquer($masque);
			$this->Format($masque);
			$penalite = $this->Penalite();
			if ($penalite < $penaliteMin){
				$penaliteMin = $penalite;
				$meilleur = $this->modules;
			}
		}
		$this->modules = $meilleur;
	}

	/* ---------- Données ---------- */

	private function Encoder($texte){
		$capacite = self::OctetsDonnees($this->version);
		$bits = '0100'.str_pad(decbin(strlen($texte)), self::BitsLongueur($this->version), '0', STR_PAD_LEFT);
		foreach (str_split($texte) as $c)
			$bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
		$bits .= str_repeat('0', min(4, 8 * $capacite - strlen($bits)));
		$bits .= str_repeat('0', (8 - strlen($bits) % 8) % 8);
		$octets = array_map('bindec', str_split($bits, 8));
		for ($complement = 0xEC; count($octets) < $capacite; $complement ^= 0xEC ^ 0x11)
			$octets[] = $complement;
		return $octets;
	}

	/* Découpe en blocs, ajoute la correction d'erreur Reed-Solomon et entrelace */
	private function Entrelacer($donnees){
		$nbBlocs = self::NB_BLOCS[$this->version];
		$nbCorrection = self::CORRECTION_PAR_BLOC[$this->version];
		$total = self::OctetsTotal($this->version);
		$nbCourts = $nbBlocs - $total % $nbBlocs;
		$longueur = intdiv($total, $nbBlocs) - $nbCorrection;
		$diviseur = self::Diviseur($nbCorrection);
		$blocs = array();
		$corrections = array();
		for ($i = 0, $debut = 0; $i < $nbBlocs; $i++){
			$n = $longueur + ($i < $nbCourts ? 0 : 1);
			$blocs[$i] = array_slice($donnees, $debut, $n);
			$corrections[$i] = self::Reste($blocs[$i], $diviseur);
			$debut += $n;
		}
		$resultat = array();
		for ($j = 0; $j <= $longueur; $j++)
			foreach ($blocs as $bloc)
				if (isset($bloc[$j]))
					$resultat[] = $bloc[$j];
		for ($j = 0; $j < $nbCorrection; $j++)
			foreach ($corrections as $correction)
				$resultat[] = $correction[$j];
		return $resultat;
	}

	private static function Produit($x, $y){
		$z = 0;
		for ($i = 7; $i >= 0; $i--){
			$z = ($z << 1) ^ (($z >> 7) * 0x11D);
			$z ^= (($y >> $i) & 1) * $x;
		}
		return $z;
	}

	private static function Diviseur($degre){
		$r = array_fill(0, $degre, 0);
		$r[$degre - 1] = 1;
		$racine = 1;
		for ($i = 0; $i < $degre; $i++){
			for ($j = 0; $j < $degre; $j++)
				$r[$j] = self::Produit($r[$j], $racine) ^ ($r[$j + 1] ?? 0);
			$racine = self::Produit($racine, 2);
		}
		return $r;
	}

	private static function Reste($donnees, $diviseur){
		$r = array_fill(0, count($diviseur), 0);
		foreach ($donnees as $octet){
			$facteur = $octet ^ array_shift($r);
			$r[] = 0;
			foreach ($diviseur as $i => $coefficient)
				$r[$i] ^= self::Produit($coefficient, $facteur);
		}
		return $r;
	}

	/* ---------- Dessin ---------- */

	private function Fixe($x, $y, $noir){
		if ($x < 0 || $y < 0 || $x >= $this->taille || $y >= $this->taille)
			return;
		$this->modules[$y][$x] = $noir ? 1 : 0;
		$this->reserves[$y][$x] = true;
	}

	private function MotifsFixes(){
		$t = $this->taille;
		for ($i = 0; $i < $t; $i++){
			$this->Fixe(6, $i, $i % 2 == 0);
			$this->Fixe($i, 6, $i % 2 == 0);
		}
		foreach (array(array(3, 3), array($t - 4, 3), array(3, $t - 4)) as $centre)
			for ($dy = -4; $dy <= 4; $dy++)
				for ($dx = -4; $dx <= 4; $dx++){
					$distance = max(abs($dx), abs($dy));
					$this->Fixe($centre[0] + $dx, $centre[1] + $dy, $distance != 2 && $distance != 4);
				}
		$positions = $this->Alignements();
		$dernier = count($positions) - 1;
		foreach ($positions as $i => $cx)
			foreach ($positions as $j => $cy){
				if (($i == 0 && $j == 0) || ($i == 0 && $j == $dernier) || ($i == $dernier && $j == 0))
					continue; // coins occupés par les repères
				for ($dy = -2; $dy <= 2; $dy++)
					for ($dx = -2; $dx <= 2; $dx++)
						$this->Fixe($cx + $dx, $cy + $dy, max(abs($dx), abs($dy)) != 1);
			}
		$this->Format(0); // réserve la place, valeur définitive après le choix du masque
		if ($this->version >= 7){
			$reste = $this->version;
			for ($i = 0; $i < 12; $i++)
				$reste = ($reste << 1) ^ (($reste >> 11) * 0x1F25);
			$bits = $this->version << 12 | $reste;
			for ($i = 0; $i < 18; $i++){
				$a = $t - 11 + $i % 3;
				$b = intdiv($i, 3);
				$this->Fixe($a, $b, ($bits >> $i) & 1);
				$this->Fixe($b, $a, ($bits >> $i) & 1);
			}
		}
	}

	private function Alignements(){
		if ($this->version == 1)
			return array();
		$n = intdiv($this->version, 7) + 2;
		$pas = intdiv($this->version * 4 + $n * 2 + 1, $n * 2 - 2) * 2;
		$positions = array();
		for ($i = 0, $p = $this->taille - 7; $i < $n - 1; $i++, $p -= $pas)
			array_unshift($positions, $p);
		array_unshift($positions, 6);
		return $positions;
	}

	private function Format($masque){
		$reste = $masque; // niveau M : bits 00
		for ($i = 0; $i < 10; $i++)
			$reste = ($reste << 1) ^ (($reste >> 9) * 0x537);
		$bits = ($masque << 10 | $reste) ^ 0x5412;
		$bit = function ($i) use ($bits){ return ($bits >> $i) & 1; };
		$t = $this->taille;
		for ($i = 0; $i <= 5; $i++)
			$this->Fixe(8, $i, $bit($i));
		$this->Fixe(8, 7, $bit(6));
		$this->Fixe(8, 8, $bit(7));
		$this->Fixe(7, 8, $bit(8));
		for ($i = 9; $i < 15; $i++)
			$this->Fixe(14 - $i, 8, $bit($i));
		for ($i = 0; $i < 8; $i++)
			$this->Fixe($t - 1 - $i, 8, $bit($i));
		for ($i = 8; $i < 15; $i++)
			$this->Fixe(8, $t - 15 + $i, $bit($i));
		$this->Fixe(8, $t - 8, 1);
	}

	private function Placer($octets){
		$i = 0;
		$total = count($octets) * 8;
		for ($droite = $this->taille - 1; $droite >= 1; $droite -= 2){
			if ($droite == 6)
				$droite = 5;
			for ($v = 0; $v < $this->taille; $v++)
				for ($j = 0; $j < 2; $j++){
					$x = $droite - $j;
					$y = (($droite + 1) & 2) == 0 ? $this->taille - 1 - $v : $v;
					if (!isset($this->reserves[$y][$x]) && $i < $total){
						$this->modules[$y][$x] = ($octets[$i >> 3] >> (7 - ($i & 7))) & 1;
						$i++;
					}
				}
		}
	}

	private function Masquer($masque){
		for ($y = 0; $y < $this->taille; $y++)
			for ($x = 0; $x < $this->taille; $x++){
				if (isset($this->reserves[$y][$x]))
					continue;
				switch ($masque){
					case 0: $v = ($x + $y) % 2; break;
					case 1: $v = $y % 2; break;
					case 2: $v = $x % 3; break;
					case 3: $v = ($x + $y) % 3; break;
					case 4: $v = (intdiv($x, 3) + intdiv($y, 2)) % 2; break;
					case 5: $v = $x * $y % 2 + $x * $y % 3; break;
					case 6: $v = ($x * $y % 2 + $x * $y % 3) % 2; break;
					default: $v = (($x + $y) % 2 + $x * $y % 3) % 2;
				}
				if ($v == 0)
					$this->modules[$y][$x] ^= 1;
			}
	}

	private function Penalite(){
		$total = 0;
		$noirs = 0;
		$lignes = array_map('implode', $this->modules);
		for ($x = 0; $x < $this->taille; $x++)
			$lignes[] = implode('', array_column($this->modules, $x));
		foreach ($lignes as $ligne){
			preg_match_all('/0{5,}|1{5,}/', $ligne, $suites);
			foreach ($suites[0] as $suite)
				$total += strlen($suite) - 2;
			$total += 40 * preg_match_all('/(?=10111010000|00001011101)/', $ligne);
			$noirs += substr_count($ligne, '1');
		}
		for ($y = 0; $y < $this->taille - 1; $y++)
			for ($x = 0; $x < $this->taille - 1; $x++){
				$somme = $this->modules[$y][$x] + $this->modules[$y][$x + 1] + $this->modules[$y + 1][$x] + $this->modules[$y + 1][$x + 1];
				if ($somme == 0 || $somme == 4)
					$total += 3;
			}
		$pourcentage = $noirs / 2 * 100 / ($this->taille * $this->taille);
		return $total + 10 * (int)floor(abs($pourcentage - 50) / 5);
	}
}

?>

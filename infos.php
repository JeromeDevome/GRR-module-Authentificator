<?php

$module_nom = "Application d'authentification";
$module_description = "Double authentification avec une application (Google Authenticator, Microsoft Authenticator, FreeOTP...) : QR code d'activation et codes de secours.";
$module_version = "1.0.0";
$module_versionBDD = 1; // A incrémenter à chaque modification de BDD
$module_autheur = "JeromeB - DEVOME";
$module_copyright = "<a href='https://www.gnu.org/licenses/gpl-3.0.html'>Licence GPL 3</a>";
$module_administrable = true;

$module_repertoire = "devome__authenticator"; // Nom de dossier = Auteur + __ + nom du module ( un espace = _ ), que des caracteres alphanumeriques sans accent
$module_ref = "devome__authenticator"; // Unique, ne doit pas changer pendant la durée de vie du module

$module_version_grr_mini = "5.0.0"; // points d'accroche hookDoubleAuth*
$module_version_grr_max = "";

// Vérification des mises à jour : maj.json, publié avec chaque release GitHub (dépôt public)
$module_url_maj = "https://github.com/JeromeDevome/GRR-module-Authentificator/releases/latest/download/maj.json";

?>

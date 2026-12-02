// Langue de l'interface : le texte français sert de clé, la traduction anglaise est cherchée ici.
// Un texte absent du dictionnaire reste en français (ajoutez-le ici pour le traduire).
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace DeR4Tizer
{
    static class L
    {
        public static bool En;

        // Réglage de langue en vigueur pour ce processus (« auto », « fr » ou « en »), fixé au démarrage avec En ; la page
        // Réglages le montre comme valeur active, un choix enregistré depuis ne vaut qu'au prochain lancement (constat T-17)
        public static string Reglage = "auto";

        public static readonly string[] Reglages = { "auto", "fr", "en" };

        // Langue de Windows de l'utilisateur : français pour toute culture française, anglais sinon
        public static bool CultureAnglaise(System.Globalization.CultureInfo culture)
        {
            return culture == null || culture.TwoLetterISOLanguageName != "fr";
        }

        // Réglage en vigueur (constat T-17) : celui de l'utilisateur s'il est lu (« auto », « fr », « en ») ; sinon « en » si
        // config.json le porte, seul choix explicite qu'il peut garder d'une version précédente (« fr » y est aussi la valeur
        // par défaut que le service écrit avec n'importe quel réglage : il ne dit pas un choix) ; sinon « auto »
        public static string ReglageEnVigueur(string utilisateur, string config)
        {
            if (System.Array.IndexOf(Reglages, utilisateur) >= 0) return utilisateur;
            return config == "en" ? "en" : "auto";
        }

        // Seule décision de la langue affichée (interface WPF, interface classique, assistant élevé, notifications locales ;
        // constat T-17). argument : langue passée par l'interface qui lance l'assistant élevé (« fr » ou « en »), qui prime :
        // l'assistant tourne sous un autre compte ou une autre élévation, dont la culture n'est pas celle de l'utilisateur.
        // Toute autre valeur est ignorée
        public static bool Choisir(string argument, string utilisateur, string config, System.Globalization.CultureInfo culture, out string reglage)
        {
            reglage = ReglageEnVigueur(utilisateur, config);
            if (argument == "fr" || argument == "en") return argument == "en";
            return reglage == "auto" ? CultureAnglaise(culture) : reglage == "en";
        }

        // Fichier du réglage par utilisateur, écrit par l'interface non élevée : jamais une donnée de sécurité, jamais envoyé
        // au service (aucune commande)
        public static string CheminReglage()
        {
            return System.IO.Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.LocalApplicationData), "deR4Tizer", "langue.txt");
        }

        [StructLayout(LayoutKind.Sequential)]
        struct InfoFichier
        {
            public uint Attributs, CreationBas, CreationHaut, AccesBas, AccesHaut, EcritureBas, EcritureHaut, Volume, TailleHaute, TailleBasse, Liens, IndexHaut, IndexBas;
        }

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string nom, uint acces, uint partage, System.IntPtr securite, uint creation, uint options, System.IntPtr modele);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle h, out InfoFichier info);

        // « auto », « fr » ou « en » ; null si le fichier est absent, illisible, trop long (plus de 64 octets), point de
        // reparse (lien, jonction) ou dossier, ou s'il porte une autre valeur. Ouvert une seule fois sans suivre de point de
        // reparse (FILE_FLAG_OPEN_REPARSE_POINT), nature jugée sur ce handle, 65 octets lus au plus (audit de #298, A298-1)
        public static string LireReglage(string chemin)
        {
            try
            {
                // GENERIC_READ, partage lecture/écriture/suppression, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT
                using (var h = CreateFileW(chemin, 0x80000000, 7, System.IntPtr.Zero, 3, 0x00200000, System.IntPtr.Zero))
                {
                    if (h.IsInvalid) return null;
                    InfoFichier info;
                    if (!GetFileInformationByHandle(h, out info) || (info.Attributs & 0x410) != 0) return null; // reparse, dossier
                    var tampon = new byte[65];
                    int lus = 0;
                    using (var flux = new System.IO.FileStream(h, System.IO.FileAccess.Read, 1))
                        for (int n; lus < tampon.Length && (n = flux.Read(tampon, lus, tampon.Length - lus)) > 0; ) lus += n;
                    if (lus > 64) return null;
                    string v = System.Text.Encoding.UTF8.GetString(tampon, 0, lus).TrimStart('\uFEFF').Trim();
                    return System.Array.IndexOf(Reglages, v) >= 0 ? v : null;
                }
            }
            catch { return null; }
        }

        // Jamais en administrateur : ce dossier est contrôlé par les programmes non élevés du compte (jonction, lien ; même
        // règle que le repère des premiers réglages, S151-01). Valeur hors liste : rien n'est écrit
        public static bool EcrireReglage(string chemin, string valeur, bool administrateur)
        {
            if (administrateur || System.Array.IndexOf(Reglages, valeur) < 0) return false;
            try
            {
                System.IO.Directory.CreateDirectory(System.IO.Path.GetDirectoryName(chemin));
                System.IO.File.WriteAllText(chemin, valeur);
                return true;
            }
            catch { return false; }
        }

        // Libellé d'un réglage ; « auto » dit la langue qu'il donne sur ce poste (le bouton actif montre la langue affichée)
        public static string Libelle(string reglage, System.Globalization.CultureInfo culture)
        {
            if (reglage == "fr") return "Français";
            if (reglage == "en") return "English";
            string donne = CultureAnglaise(culture) ? "English" : "Français";
            return En ? "Automatic (Windows: " + donne + ")" : "Automatique (Windows : " + donne + ")";
        }

        // Ce que la page Réglages dit sous le choix : langue affichée, et le choix enregistré s'il ne vaut qu'au prochain
        // lancement (enregistre : réglage lu dans le fichier de l'utilisateur, null s'il n'y en a pas)
        public static string EtatReglage(string enVigueur, string enregistre, bool administrateur, System.Globalization.CultureInfo culture)
        {
            string texte = En ? "Displayed language: English." : "Langue affichée : français.";
            if (enregistre != null && enregistre != enVigueur)
                texte += " " + (En ? "Choice saved: " : "Choix enregistré : ") + Libelle(enregistre, culture)
                    + (En ? ", applied the next time the interface starts (Quit from the icon near the clock, then open deR4Tizer again)."
                          : ", appliqué au prochain lancement de l'interface (Quitter depuis l'icône près de l'horloge, puis rouvrir deR4Tizer).");
            if (administrateur)
                texte += " " + (En ? "The language can only be changed from the interface run without administrator rights."
                                   : "La langue ne se change que depuis l'interface lancée sans droits d'administrateur.");
            return texte;
        }

        public static string T(string fr)
        {
            string en;
            return En && fr != null && Anglais.TryGetValue(fr, out en) ? en : fr;
        }

        // Techniques ATT&CK d'une alerte (« T1059.001 PowerShell / T1027 Code obscurci ») : chaque libellé traduit à part
        // (couverture ATT&CK, lot 2 : une alerte peut porter plusieurs techniques)
        public static string Mitre(string m)
        {
            if (string.IsNullOrEmpty(m)) return m ?? "";
            var p = m.Split(new[] { " / " }, System.StringSplitOptions.None);
            for (int i = 0; i < p.Length; i++) p[i] = T(p[i]);
            return string.Join(" / ", p);
        }

        static readonly Dictionary<string, string> Anglais = new Dictionary<string, string>
        {
            // Phase 4 : pages Incidents et Santé
            { "Incidents", "Incidents" }, { "Santé", "Health" },
            { "Surveillance des menaces réseau", "Network threat monitoring" }, { "service système", "system service" },
            { "Listes de menaces", "Threat lists" },
            { "Vue d'ensemble", "Overview" }, { "Surveillance", "Monitoring" }, { "Protection", "Protection" },
            { "Système et confidentialité", "System and privacy" }, { "Page introuvable.", "Page not found." },
            { "État inconnu : rien n'est publié par le service pour l'instant.", "Unknown state: the service has published nothing yet." },
            { "{0} point à traiter", "{0} issue to act on" }, { "{0} points à traiter", "{0} issues to act on" },
            { "Rien d'avéré, {0} point à surveiller", "Nothing confirmed, {0} point to watch" },
            { "Rien d'avéré, {0} points à surveiller", "Nothing confirmed, {0} points to watch" },
            { "Aucun problème relevé", "No issue found" }, { "À traiter", "To act on" }, { "À surveiller", "To watch" },
            { "Toutes", "All" }, { "Suspectes", "Suspicious" }, { "Critiques", "Critical" }, { "Infos", "Info" }, { "Critique", "Critical" }, { "Alerte", "Alert" }, { "Info", "Info" },
            { "Aucune alerte de ce niveau.", "No alert at this level." }, { "Les {0} plus récentes sont affichées.", "The {0} most recent are shown." },
            { "Agir", "Act" }, { "Technique", "Technique" }, { "Que faire", "What to do" },
            { "Lecture en cours…", "Reading…" }, { "MITRE", "MITRE" }, { "max {0} par tranche, hauteur en racine carrée", "max {0} per slice, square-root height" }, { "Incidents de corrélation", "Correlation incidents" },
            { "Aucun événement pour cette recherche.", "No event for this search." },
            { "Texte cherché dans les événements (utilisateur, IP, programme, message…)", "Text searched in the events (user, IP, program, message…)" }, { "bloqué", "blocked" }, { "non", "no" }, { "sessions", "sessions" }, { "Désactiver l'IPS", "Turn off the IPS" },
            { "Activer l'IPS : bloquer au pare-feu l'adresse distante des règles « drop » ou de priorité 1", "Turn on the IPS: block at the firewall the remote address of \"drop\" or priority 1 rules" },
            { "Rien d'enregistré pour cette vue.", "Nothing recorded for this view." }, { "ids.json absent ou illisible : rien n'est conclu.", "ids.json missing or unreadable: nothing is concluded." }, { "Alerte levée le", "Alert raised at" }, { "Processus qui porte ce PID lancé le", "Process with this PID started at" }, { "illisible", "unreadable" },
            { "Le processus qui porte ce PID a été lancé après l'alerte : ce n'est pas le programme de l'alerte. Rien n'est envoyé.",
              "The process with this PID was started after the alert: it is not the program of the alert. Nothing is sent." },
            { "Ce processus est terminé : son PID a pu être repris par un autre programme. Rien n'est envoyé.",
              "This process has ended: its PID may have been taken over by another program. Nothing is sent." },
            { "En ordre et informations", "In order and information" },
            { "Service hors ligne : rien n'est surveillé", "Service offline: nothing is being monitored" }, { "Service à vérifier", "Service needs checking" },
            { "Ouvrir la page {0}", "Open the {0} page" },
            { "Coupe Internet sur ce poste ; la portée et le retour arrière sont dits avant d'agir.", "Cuts this computer off the Internet; the scope and how to undo it are stated before acting." },
            { "Rétablit Internet sur ce poste ; ce qui sera fait est dit avant d'agir.", "Restores Internet access on this computer; what will be done is stated before acting." },
            { "Réponses en cours", "Ongoing responses" }, { "domaines", "domains" },
            { "SERVICE EN LIGNE", "SERVICE ONLINE" }, { "SERVICE NON INSTALLÉ", "SERVICE NOT INSTALLED" }, { "SERVICE", "SERVICE" },
            { "arrêté", "stopped" }, { "démarrage…", "starting…" }, { "arrêt…", "stopping…" },
            { "PROCESSUS", "PROCESSES" }, { "DEFENDER (FALSIFICATION OFF)", "DEFENDER (TAMPER PROTECTION OFF)" },
            { "DEFENDER DÉSACTIVÉ", "DEFENDER DISABLED" }, { "BUREAU À DISTANCE ACTIF", "REMOTE DESKTOP ON" },
            { "PRISE EN MAIN", "REMOTE CONTROL" }, { "mis à jour", "updated" }, { "service démarré le", "service started on" },
            { "journal DNS inactif : impossible de repérer les IP contactées directement", "DNS log off: addresses contacted directly cannot be identified" }, { "Ouvert", "Open" }, { "Pris en charge", "In progress" }, { "Clos", "Closed" },
            { "résolu", "resolved" }, { "faux positif", "false positive" }, { "risque accepté", "risk accepted" },
            { "Résolu", "Resolved" }, { "Faux positif", "False positive" }, { "Risque accepté", "Risk accepted" },
            { "Note de {0} caractères au plus.", "Note of {0} characters at most." },
            { "La note ne doit contenir ni retour à la ligne ni caractère de mise en forme.", "The note must not contain line breaks or formatting characters." },
            { "Ouvert le", "Opened on" }, { "règles", "rules" }, { "alertes", "alerts" }, { "Récidive : incident clos précédent", "Recurrence: previous closed incident" },
            { "(alertes gardées ici : {0} sur {1})", "(alerts kept here: {0} of {1})" }, { "Aucune.", "None." }, { "Sélectionnez une ligne pour lire son détail en entier.", "Select a line to read its full detail." }, { "Chronologie", "Timeline" },
            { "Pas encore calculée, ou illisible.", "Not computed yet, or unreadable." }, { "[rattaché par le seul nom du fichier]", "[linked by file name only]" },
            { "Tronquée : seuls les premiers et les derniers éléments sont gardés.", "Truncated: only the first and last items are kept." },
            { "Lecture des événements incomplète : des étapes peuvent manquer.", "Event reading incomplete: steps may be missing." },
            { "{0} événement(s) perdus depuis le démarrage du service : des étapes peuvent manquer.", "{0} event(s) lost since the service started: steps may be missing." },
            { "{0} événement(s) sans heure UTC, non placés.", "{0} event(s) without UTC time, not placed." }, { "Calculée (UTC) :", "Computed (UTC):" }, { "Transitions", "Transitions" },
            { "SANTÉ : DEFENDER NON SURVEILLÉ", "HEALTH: DEFENDER NOT MONITORED" }, { "SANTÉ : À VÉRIFIER", "HEALTH: TO CHECK" }, { "ÉTAT ANCIEN : SERVICE À VÉRIFIER", "OLD STATE: CHECK THE SERVICE" },
            { "Service", "Service" }, { "état illisible", "unreadable state" }, { "etat.json absent ou illisible : le service est peut-être arrêté.", "etat.json missing or unreadable: the service may be stopped." },
            { "état ancien", "old state" }, { "en marche", "running" }, { "Cet état n'est plus à jour : tout ce qui suit peut être ancien ; service à vérifier.", "This state is out of date: everything below may be old; check the service." },
            { "démarré le", "started on" }, { "Protection du dossier de données", "Data folder protection" }, { "vérifiée", "verified" }, { "en échec", "failing" },
            { "Sysmon (facultatif) absent : WMI le remplace, les programmes très brefs peuvent échapper à la surveillance (PRC-001 à PRC-005 dégradées)", "Sysmon (optional) not installed: WMI replaces it, very short-lived programs may escape monitoring (PRC-001 to PRC-005 degraded)" },
            { "Sysmon (facultatif) absent : l'audit des créations de programmes (4688) le remplace, les programmes brefs sont vus avec leur ligne de commande", "Sysmon (optional) not installed: process creation auditing (4688) replaces it, short-lived programs are seen with their command line" },
            // Noms des techniques ATT&CK (mitre.rs, NOMS ; couverture ATT&CK, lot 2)
            { "T1489 Arrêt de services", "T1489 Service stop" },
            { "T1572 Tunnel de protocole", "T1572 Protocol tunneling" },
            { "T1069.001 Découverte des groupes locaux", "T1069.001 Local groups discovery" },
            { "T1003.001 Vidage de la mémoire de LSASS", "T1003.001 LSASS memory" },
            { "T1021 Services distants", "T1021 Remote Services" },
            { "T1021.001 Bureau à distance", "T1021.001 Remote Desktop Protocol" },
            { "T1027 Code obscurci", "T1027 Obfuscated files or information" },
            { "T1041 Exfiltration par le canal de contrôle", "T1041 Exfiltration over C2 channel" },
            { "T1047 WMI détourné", "T1047 Windows Management Instrumentation" },
            { "T1048.003 Exfiltration par un protocole non chiffré", "T1048.003 Exfiltration over unencrypted protocol" },
            { "T1053.005 Tâche planifiée", "T1053.005 Scheduled task" },
            { "T1068 Élévation de privilèges par une faille (pilote vulnérable)", "T1068 Exploitation for privilege escalation (vulnerable driver)" },
            { "T1071.001 Communication par protocole web", "T1071.001 Web protocols" },
            { "T1071.004 Communication via DNS", "T1071.004 DNS" },
            { "T1078.003 Compte local valide", "T1078.003 Valid local account" },
            { "T1098 Manipulation de compte", "T1098 Account manipulation" },
            { "T1105 Téléchargement d'outils", "T1105 Ingress tool transfer" },
            { "T1110 Force brute", "T1110 Brute force" },
            { "T1112 Registre modifié", "T1112 Modify registry" },
            { "T1136.001 Compte local créé", "T1136.001 Local account created" },
            { "T1176.001 Extension de navigateur", "T1176.001 Browser extension" },
            { "T1187 Authentification forcée", "T1187 Forced authentication" },
            { "T1197 Tâches BITS", "T1197 BITS jobs" },
            { "T1200 Matériel ajouté", "T1200 Hardware additions" },
            { "T1204.002 Fichier piégé lancé par l'utilisateur", "T1204.002 Malicious file run by the user" },
            { "T1218 Binaire système détourné", "T1218 System binary proxy execution" },
            { "T1218.007 Paquet MSI détourné", "T1218.007 Msiexec" },
            { "T1218.011 Rundll32 détourné", "T1218.011 Rundll32" },
            { "T1219 Outil d'accès à distance", "T1219 Remote access tools" },
            { "T1539 Vol de cookies de session", "T1539 Steal web session cookie" },
            { "T1543.003 Service Windows", "T1543.003 Windows service" },
            { "T1546.003 Abonnement WMI", "T1546.003 WMI event subscription" },
            { "T1547.001 Clés Run et dossier Démarrage", "T1547.001 Registry Run keys / Startup folder" },
            { "T1552 Identifiants non protégés", "T1552 Unsecured credentials" },
            { "T1555.003 Identifiants des navigateurs", "T1555.003 Credentials from web browsers" },
            { "T1557 Interception (adversaire au milieu)", "T1557 Adversary-in-the-middle" },
            { "T1557.001 Empoisonnement de la résolution de noms", "T1557.001 Name resolution poisoning" },
            { "T1557.002 Usurpation ARP", "T1557.002 ARP cache poisoning" },
            { "T1557.003 Serveur DHCP pirate", "T1557.003 DHCP spoofing" },
            { "T1566.001 Pièce jointe piégée", "T1566.001 Spearphishing attachment" },
            { "T1566.002 Lien d'hameçonnage", "T1566.002 Spearphishing link" },
            { "T1569.002 Exécution par un service", "T1569.002 Service execution" },
            { "T1685 Protections désactivées ou modifiées", "T1685 Disable or modify tools" },
            { "T1685.001 Journalisation désactivée ou modifiée", "T1685.001 Disable or modify Windows event log" },
            { "T1685.005 Journaux d'événements effacés", "T1685.005 Clear Windows event logs" },
            { "T1686.003 Pare-feu de Windows modifié", "T1686.003 Windows host firewall modified" },
            // Textes fixes du service (mitre.rs : techniques et conseils), noms des collectes, conséquences (revue de l'auditeur du 2026-11-21, point 3)
            { "T1486 Chiffrement de données (rançongiciel)", "T1486 Data encrypted for impact (ransomware)" },
            { "Cliquez sur PANIQUE pour couper Internet, puis éteignez le PC si des fichiers changent d'extension. Ne payez pas : contactez un professionnel et restaurez vos sauvegardes.", "Click PANIC to cut the Internet, then turn the PC off if file extensions are changing. Do not pay: contact a professional and restore your backups." },
            { "T1204 Exécution par l'utilisateur", "T1204 User execution" },
            { "Tuez la chaîne (bouton « Agir » de l'alerte : tuer le processus et ses enfants), mettez le dernier programme en quarantaine, puis lancez une analyse hors ligne de Microsoft Defender.", "Kill the chain (the alert's “Act” button: kill the process and its children), quarantine the last program, then run a Microsoft Defender offline scan." },
            { "T1555 Identifiants des navigateurs / T1539 Vol de cookies de session", "T1555 Credentials from web browsers / T1539 Steal web session cookie" },
            { "Mettez le programme en quarantaine, puis depuis un AUTRE appareil : changez vos mots de passe importants et déconnectez toutes les sessions (Google, Discord, Telegram, banque).", "Quarantine the program, then from ANOTHER device: change your important passwords and sign out of all sessions (Google, Discord, Telegram, bank)." },
            { "T1071 Communication avec un serveur de contrôle", "T1071 Communication with a command-and-control server" },
            { "Le programme parle à un serveur connu pour piloter des malwares. Isolez-le du réseau, mettez-le en quarantaine et lancez une analyse hors ligne de Defender.", "The program talks to a server known to control malware. Isolate it from the network, quarantine it and run a Defender offline scan." },
            { "T1071.004 Communication via DNS / T1566 Hameçonnage", "T1071.004 Communication over DNS / T1566 Phishing" },
            { "Un programme a cherché un domaine malveillant ou d'hameçonnage. Si vous venez de cliquer sur un lien, ne saisissez aucun mot de passe ; sinon identifiez le programme dans Connexions.", "A program looked up a malicious or phishing domain. If you just clicked a link, do not type any password; otherwise identify the program in Connections." },
            { "T1562.001 Affaiblissement des défenses", "T1562.001 Impair defenses" },
            { "Ouvrez Sécurité Windows > Protection contre les virus > Exclusions et supprimez l'exclusion si vous ne l'avez pas ajoutée vous-même.", "Open Windows Security > Virus protection > Exclusions and remove the exclusion if you did not add it yourself." },
            { "Réactivez la protection dans Sécurité Windows. Si elle se recoupe toute seule, un malware est probablement actif : analyse hors ligne de Defender.", "Turn protection back on in Windows Security. If it turns itself off again, malware is probably active: run a Defender offline scan." },
            { "Réactivez la protection en temps réel dans Sécurité Windows.", "Turn real-time protection back on in Windows Security." },
            { "Détection antivirus", "Antivirus detection" },
            { "Vérifiez dans Sécurité Windows > Historique de protection que la menace a bien été supprimée ou mise en quarantaine.", "Check in Windows Security > Protection history that the threat was removed or quarantined." },
            { "T1068 Élévation de privilèges / BYOVD", "T1068 Privilege escalation / BYOVD" },
            { "Un pilote connu pour permettre de désactiver les antivirus est présent. Identifiez le logiciel qui l'a installé et désinstallez-le ; activez la règle ASR « pilotes vulnérables » (page Baseline).", "A driver known to let attackers turn antivirus off is present. Find the software that installed it and uninstall it; turn on the “vulnerable drivers” ASR rule (Baseline page)." },
            { "T1219 Logiciel d'accès à distance", "T1219 Remote access software" },
            { "Si vous n'avez pas lancé cet outil vous-même (ou si quelqu'un au téléphone vous l'a demandé), cliquez sur PANIQUE : c'est le scénario des arnaques au faux support technique.", "If you did not start this tool yourself (or someone on the phone asked you to), click PANIC: this is how fake tech-support scams work." },
            { "T1133 Services distants exposés", "T1133 Exposed remote services" },
            { "Le PC est joignable depuis Internet. Dans l'interface de votre box, désactivez la DMZ, l'UPnP et les redirections de ports que vous ne connaissez pas ; isolez le programme qui écoute s'il vous est inconnu.", "The PC can be reached from the Internet. In your router's interface, turn off the DMZ, UPnP and any port forwarding you do not know; isolate the listening program if you do not know it." },
            { "T1562.004 Désactivation du pare-feu", "T1562.004 Firewall disabled" },
            { "Toutes les règles ont disparu : réinitialisez le pare-feu (Sécurité Windows > Pare-feu > Restaurer les paramètres par défaut) et lancez une analyse hors ligne de Defender.", "All the rules are gone: reset the firewall (Windows Security > Firewall > Restore defaults) and run a Defender offline scan." },
            { "T1562.004 Modification du pare-feu", "T1562.004 Firewall changed" },
            { "Si vous ne reconnaissez pas le programme auteur ni la règle, supprimez la règle (wf.msc) et mettez le programme en quarantaine.", "If you recognise neither the program that made it nor the rule, delete the rule (wf.msc) and quarantine the program." },
            { "Quelqu'un se connecte à ce PC depuis Internet. Si vous n'attendez rien de tel, isolez le programme concerné.", "Someone is connecting to this PC from the Internet. If you expect nothing of the kind, isolate the program involved." },
            { "T1059.001 PowerShell", "T1059.001 PowerShell" },
            { "Code PowerShell caché ou téléchargé : tuez le processus et regardez son parent dans Connexions ou dans la chaîne.", "Hidden or downloaded PowerShell code: kill the process and look at its parent in Connections or in the chain." },
            { "T1218 Exécution par un binaire système détourné", "T1218 System binary proxy execution" },
            { "Un outil de Windows est détourné pour lancer du code. Tuez le processus et identifiez ce qui l'a lancé.", "A Windows tool is being misused to run code. Kill the process and find what started it." },
            { "T1566.001 Pièce jointe piégée / T1204.002", "T1566.001 Malicious attachment / T1204.002" },
            { "Un document a lancé un programme : refermez-le sans activer les macros, tuez la chaîne et supprimez la pièce jointe.", "A document started a program: close it without enabling macros, kill the chain and delete the attachment." },
            { "T1490 Suppression des sauvegardes", "T1490 Backup deletion" },
            { "Typique d'un rançongiciel juste avant le chiffrement : cliquez sur PANIQUE et éteignez le PC.", "Typical of ransomware just before encryption: click PANIC and turn the PC off." },
            { "T1071 Communication périodique (beaconing)", "T1071 Periodic communication (beaconing)" },
            { "Le programme contacte la même adresse à intervalle régulier, comme un RAT qui attend ses ordres. Vérifiez qu'il s'agit d'un logiciel que vous connaissez.", "The program contacts the same address at regular intervals, like a RAT waiting for orders. Check that it is software you know." },
            { "T1547 Démarrage automatique / T1053 Tâche planifiée", "T1547 Autostart / T1053 Scheduled task" },
            { "Si vous ne reconnaissez pas cette entrée, ouvrez l'emplacement du fichier, mettez-le en quarantaine et désactivez l'entrée (Autoruns ou Gestionnaire des tâches).", "If you do not recognise this entry, open the file location, quarantine the file and disable the entry (Autoruns or Task Manager)." },
            { "T1176 Extension de navigateur", "T1176 Browser extension" },
            { "Si vous n'avez pas installé cette extension, supprimez-la depuis la page des extensions du navigateur.", "If you did not install this extension, remove it from the browser's extensions page." },
            { "T1125 Capture vidéo", "T1125 Video capture" },
            { "Si vous ne reconnaissez pas ce programme, fermez-le et mettez-le en quarantaine.", "If you do not recognise this program, close it and quarantine it." },
            { "T1123 Capture audio", "T1123 Audio capture" },
            { "T1565 Manipulation de données", "T1565 Data manipulation" },
            { "Ouvrez le fichier hosts (C:\\Windows\\System32\\drivers\\etc\\hosts) et retirez les lignes que vous n'avez pas ajoutées.", "Open the hosts file (C:\\Windows\\System32\\drivers\\etc\\hosts) and remove the lines you did not add." },
            { "T1562 Affaiblissement des défenses", "T1562 Impair defenses" },
            { "Un réglage de sécurité a été défait. Réappliquez-le depuis la page Baseline et cherchez quel programme l'a modifié.", "A security setting was undone. Apply it again from the Baseline page and find which program changed it." },
            { "T1071 Communication sans résolution DNS", "T1071 Communication without DNS lookup" },
            { "Les malwares contactent souvent une IP en dur. Vérifiez le programme ; isolez-le s'il est inconnu.", "Malware often contacts a hard-coded IP. Check the program; isolate it if you do not know it." },
            { "T1036 Programme inconnu", "T1036 Unknown program" },
            { "Programme sans signature d'éditeur : vérifiez son origine (page Connexions, raisons de la ligne).", "Program with no publisher signature: check where it comes from (Connections page, the row's reasons)." },
            { "Tuez la chaîne (clic droit), mettez le dernier programme en quarantaine, puis lancez une analyse hors ligne de Microsoft Defender.", "Kill the chain (the alert's “Act” button: kill the process and its children), quarantine the last program, then run a Microsoft Defender offline scan." },
            { "Un pilote connu pour permettre de désactiver les antivirus est présent. Identifiez le logiciel qui l'a installé et désinstallez-le ; activez la règle ASR « pilotes vulnérables » (onglet Baseline).", "A driver known to let attackers turn antivirus off is present. Find the software that installed it and uninstall it; turn on the “vulnerable drivers” ASR rule (Baseline page)." },
            { "Un réglage de sécurité a été défait. Réappliquez-le depuis l'onglet Baseline et cherchez quel programme l'a modifié.", "A security setting was undone. Apply it again from the Baseline page and find which program changed it." },
            { "Programme sans signature d'éditeur : vérifiez son origine (onglet Connexions, colonne Raisons).", "Program with no publisher signature: check where it comes from (Connections page, the row's reasons)." },
            { "TECHNIQUE", "TECHNIQUE" },
            { "QUE FAIRE", "WHAT TO DO" },
            { "interface de deR4Tizer non surveillée dans les sessions ouvertes", "deR4Tizer interface not monitored in open sessions" },
            { "changement de serveur DNS des cartes non vu", "change of adapter DNS servers not seen" },
            { "filtrage par nom de domaine suspendu : rien n'est bloqué, le DNS du poste passe par les serveurs d'origine", "domain name filtering suspended: nothing is blocked, the computer's DNS goes through the original servers" },
            { "Table des connexions", "Connection table" },
            { "Liste des programmes", "Program list" },
            { "Sysmon (facultatif)", "Sysmon (optional)" },
            { "Démarrages de programmes (WMI)", "Program starts (WMI)" },
            { "Audit des créations de programmes (4688)", "Process creation auditing (4688)" },
            { "Journal DNS de Windows", "Windows DNS log" },
            { "Journal de Microsoft Defender", "Microsoft Defender log" },
            { "État de Microsoft Defender", "Microsoft Defender status" },
            { "Journal de sécurité", "Security log" },
            { "Audit des données sensibles", "Sensitive data audit" },
            { "Journal système", "System log" },
            { "Journal du pare-feu", "Firewall log" },
            { "Journal des paquets du pare-feu", "Firewall packet log" },
            { "Démarrages automatiques", "Autostart entries" },
            { "Réglages de sécurité", "Security settings" },
            { "Listes d'adresses malveillantes", "Malicious address lists" },
            { "Listes de domaines malveillants", "Malicious domain lists" },
            { "Liste des pilotes vulnérables", "Vulnerable driver list" },
            { "Fichiers leurres", "Canary files" },
            { "Extensions des navigateurs", "Browser extensions" },
            { "Capture du trafic", "Traffic capture" },
            { "Capture du réseau local", "Local network capture" },
            { "Sessions ouvertes", "Open sessions" },
            { "Serveurs DNS des cartes", "Adapter DNS servers" },
            { "Filtrage par nom de domaine", "Domain name filtering" },
            { "Interface par session", "Interface per session" }, { "non publié", "not published" },
            { "Exceptions", "Exceptions" }, { "à reposer", "to set again" },
            { "{0} exception(s) d'une version précédente ne s'appliquent plus : leurs alertes reparaissent ; reposez celles qui restent justifiées.",
              "{0} exception(s) from a previous version no longer apply: their alerts show again; set again those that are still justified." },
            { "{0} comportement(s) appris d'une version précédente sont oubliés.", "{0} learned behaviour(s) from a previous version are forgotten." },
            { "Réglages : « Effacer les exceptions d'une version précédente » retire cette ligne.", "Settings: \"Clear exceptions from a previous version\" removes this line." },
            { "Effacer les exceptions d'une version précédente", "Clear exceptions from a previous version" },
            { "en mémoire seulement", "in memory only" },
            { "Liste des alertes", "List of alerts" },
            { "pas à jour", "not up to date" },
            { "{0} alerte(s) récente(s) pas encore dans la liste : le fichier des alertes n'a pas pu être écrit depuis {1}, souvent parce qu'un autre programme le tient ouvert. Elles sont gardées par le service et remontées si la remontée est réglée et si leur niveau atteint le niveau minimal de la remontée ; elles apparaîtront ici dès que le fichier sera écrit (nouvel essai toutes les 30 s).",
              "{0} recent alert(s) not yet in the list: the alerts file could not be written since {1}, often because another program holds it open. The service keeps them, and they are forwarded if alert forwarding is set up and their level reaches the minimum forwarding level; they will appear here as soon as the file is written (new attempt every 30 s)." },
            { "présente mais non chargée", "present but not loaded" },
            { "config.json est présent mais n'a pas pu être chargé au démarrage (illisible, refusé ou mal formé) : le service tourne avec la configuration par défaut, ne réécrit pas le fichier et refuse les réglages (SAN-014). Voir le journal du service, corriger ou retirer config.json, puis redémarrer le service.",
              "config.json is present but could not be loaded at startup (unreadable, refused or malformed): the service runs with the default configuration, does not rewrite the file and refuses settings (SAN-014). See the service log, fix or remove config.json, then restart the service." },
            { "apprentissage.json n'a pas pu être chargé au démarrage (droits, verrou ou contenu mal formé) : il n'est pas réécrit, et les exceptions posées depuis seront perdues au redémarrage du service. Voir le journal du service.",
              "apprentissage.json could not be loaded at startup (rights, lock or malformed content): it is not rewritten, and exceptions set since then will be lost when the service restarts. See the service log." },
            { "Registre des réponses", "Response register" }, { "écrit", "written" }, { "lecture refusée", "read refused" }, { "contenu illisible", "unreadable content" },
            { "reponses.json est mal formé : aucune action automatique (REP-002) et rien n'est enregistré ; retirez ce fichier du dossier de données puis redémarrez le service. Les échéances de la session seront perdues au redémarrage.",
              "reponses.json is malformed: no automatic action (REP-002) and nothing is recorded; remove this file from the data folder, then restart the service. The session's deadlines will be lost on restart." },
            { "La protection du dossier de données est en échec (voir sa ligne) : reponses.json n'est pas écrit tant qu'elle n'est pas rétablie, les échéances de la session seront perdues au redémarrage.",
              "Data folder protection is failing (see its line): reponses.json is not written until it is restored, and the session's deadlines will be lost on restart." },
            { "reponses.json n'a pas pu être lu au démarrage : il n'est jamais écrasé, la garde et les échéances tiennent en mémoire seulement et seront perdues au redémarrage du service.",
              "reponses.json could not be read at startup: it is never overwritten, so the guard and the deadlines are kept in memory only and will be lost when the service restarts." },
            { "reponses.json ne peut pas être écrit (nouvel essai toutes les 5 s) : les actions en cours et leurs échéances ne sont pas enregistrées, elles seront perdues au redémarrage si l'écriture ne reprend pas.",
              "reponses.json cannot be written (new attempt every 5 s): ongoing actions and their deadlines are not recorded, and will be lost on restart if writing does not resume." },
            { "Le service ne publie pas cet état : une interface absente lève SAN-010 ou SAN-011, dans la page Alertes.", "The service does not publish this state: a missing interface raises SAN-010 or SAN-011, on the Alerts page." },
            { "aucune", "none" }, { "Remontée", "Reporting" }, { "notifications.json absent ou illisible.", "notifications.json missing or unreadable." }, { "non configurée", "not configured" },
            { "{0} envoi(s), {1} en attente, {2} abandonnée(s)", "{0} sent, {1} pending, {2} dropped" }, { "échec depuis", "failing since" }, { "lue le", "read on" }, { "depuis", "since" },
            { "Alertes regroupées par programme ou destination, à suivre jusqu'à leur clôture. Sélectionnez un incident pour voir ses alertes, sa chronologie et ses transitions.", "Alerts grouped by program or destination, to follow until closure. Select an incident to see its alerts, timeline and transitions." },
            { "Prendre en charge", "Take over" }, { "Clore…", "Close…" }, { "Rouvrir", "Reopen" }, { "Entité", "Entity" }, { "Règles", "Rules" },
            { "Dernière activité (UTC)", "Last activity (UTC)" }, { "{0} incident(s), {1} non clos", "{0} incident(s), {1} not closed" }, { "Sélectionnez un incident.", "Select an incident." },
            { "Clore l'incident", "Close the incident" }, { "Continuer", "Continue" }, { "Annuler", "Cancel" }, { "Motif", "Reason" }, { "Note (facultative, {0} caractères au plus)", "Note (optional, {0} characters at most)" },
            { "Ce que deR4Tizer voit réellement : une collecte indisponible, c'est une détection qui ne peut pas se déclencher. Chaque ligne dit sa source et sa date.", "What deR4Tizer really sees: an unavailable collection is a detection that cannot fire. Each line gives its source and date." },
            { "Sujet", "Subject" }, { "Vérifié", "Checked" }, { "Rien à vérifier.", "Nothing to check." }, { "{0} point(s) à vérifier.", "{0} item(s) to check." },
            { "Suivi illisible : rien n'est conclu ; dernière liste lue affichée.", "Tracking file unreadable: nothing is concluded; last list read shown." },
            { "Aucun incident enregistré, mais état des collectes illisible : rien n'est conclu.", "No incident recorded, but collection state unreadable: nothing is concluded." },
            { "Lecture bloquée : affichage ancien.", "Read blocked: old display." },
            { "Aucun incident enregistré, mais {0} collecte(s) en panne : des détections ne peuvent pas se déclencher.", "No incident recorded, but {0} collection(s) failing: some detections cannot fire." },
            { "Aucun incident enregistré.", "No incident recorded." }, { "ÉTAT ILLISIBLE : SERVICE OU DROITS DU COMPTE À VÉRIFIER", "UNREADABLE STATE: CHECK THE SERVICE OR ACCOUNT RIGHTS" },
            { "secrets enregistrés", "secrets recorded" }, { "sans secret enregistré", "no secret recorded" },
            // Ligne « Mise à jour » de la page Santé (audit du 2026-11-23, A-3-2 et T-12)
            { "pas encore vérifiée", "not checked yet" }, { "contrôlée", "checked" }, { "manifeste plus ancien", "older manifest" },
            { "dernier contrôle en échec", "last check failed" }, { "en échec depuis plus de 24 h", "failing for more than 24 h" },
            { "maj.json absent ou illisible : premier contrôle 10 min après le démarrage du service.", "maj.json missing or unreadable: first check 10 min after the service starts." },
            { "Le manifeste publié annonce la version {0}, plus ancienne que la version installée ({1}) : un manifeste remplacé peut geler les mises à jour ; vérifiez la page des versions du projet.",
              "The published manifest announces version {0}, older than the installed version ({1}): a replaced manifest can freeze updates; check the project's releases page." },
            { "nouvel essai dans 15 min, puis 1 h, puis chaque jour", "new attempt in 15 min, then 1 h, then daily" },
            { "aucune mise à jour ne peut être vue ni installée tant que le manifeste ne se lit pas.", "no update can be seen or installed until the manifest can be read." },
            // Navigation et pages
            { "Connexions", "Connections" }, { "Alertes", "Alerts" }, { "Chaînes", "Chains" }, { "Vie privée", "Privacy" },
            { "Pare-feu", "Firewall" }, { "Navigation", "Browsing" }, { "Démarrage auto", "Autostart" }, { "Baseline", "Baseline" }, { "Extensions", "Extensions" },
            { "Blocages", "Blocks" }, { "Quarantaine", "Quarantine" }, { "Menaces", "Threats" }, { "Réglages", "Settings" },
            { "Suspecte", "Suspicious" }, { "Menace", "Threat" }, { "Réglages de sécurité recommandés : {0} appliqués", "Recommended security settings: {0} applied" }, { "Réglages de sécurité appliqués", "Security settings applied" },
            { "Chronologie des événements. Flèches gauche et droite pour parcourir les tranches, Entrée pour filtrer.", "Event timeline. Left and right arrows to move between time slices, Enter to filter." },
            { "{0} à {1} : {2} infos, {3} alertes, {4} critiques", "{0} to {1}: {2} info, {3} alerts, {4} critical" },
            { "Chaînes de processus", "Process chains" }, { "Vie privée et accès", "Privacy and access" },
            { "Pare-feu et exposition à Internet", "Firewall and Internet exposure" }, { "Démarrage automatique", "Autostart" },
            { "Baseline de sécurité", "Security baseline" }, { "Extensions de navigateur", "Browser extensions" },
            { "Menaces et réponses automatiques", "Threats and automatic responses" },
            { "Flux sortants en direct. Survolez une ligne pour le chemin, la ligne de commande et l'origine du fichier ; clic droit pour bloquer ou réagir.",
              "Live outbound flows. Hover a row for the path, command line and file origin; right-click to block or respond." },
            { "Critique : menace avérée. Alerte : comportement suspect. Info : première fois qu'un programme fait quelque chose.",
              "Critical: confirmed threat. Alert: suspicious behaviour. Info: first time a program does something." },
            { "Qui a lancé quoi. Le score s'additionne sur toute la chaîne : une suite d'actions banales une à une devient visible. Alerte au-delà de 12.",
              "Who launched what. The score adds up along the chain: a series of individually harmless actions becomes visible. Alert above 12." },
            { "Caméra, micro, prise en main à distance et ports ouverts sur le réseau.", "Camera, microphone, remote control and ports open to the network." },
            { "Paquets entrants venus d'Internet (journal du pare-feu) et changements de règles avec le programme qui les a faits.",
              "Inbound packets from the Internet (firewall log) and rule changes with the program that made them." },
            { "Tout ce qui se lance avec Windows. Une entrée nouvelle ou modifiée déclenche une alerte.",
              "Everything that starts with Windows. A new or modified entry raises an alert." },
            { "Inspirée des baselines Intune et Microsoft, appliquée par la stratégie de groupe locale. La journalisation est appliquée automatiquement ; le reste à votre demande.",
              "Inspired by the Intune and Microsoft baselines, applied through local Group Policy. Logging is applied automatically; the rest on request." },
            { "Une extension avec des permissions sensibles peut lire vos pages, vos cookies ou vos saisies. Une nouvelle extension déclenche une alerte.",
              "An extension with sensitive permissions can read your pages, cookies or keystrokes. A new extension raises an alert." },
            { "Domaines redirigés vers 127.0.0.1 (fichier hosts), IP bloquées et programmes isolés au pare-feu.",
              "Domains redirected to 127.0.0.1 (hosts file), IPs blocked and programs isolated at the firewall." },
            { "Fichiers retirés de leur emplacement et rendus inexécutables. Ils peuvent être restaurés.",
              "Files removed from their location and made non-executable. They can be restored." },
            { "Listes open source téléchargées toutes les 12 h par le service, et réactions automatiques.",
              "Open-source lists downloaded every 12 h by the service, and automatic responses." },
            { "Langue, envoi des alertes à un SIEM (syslog), API d'export et export des journaux.",
              "Language, alert forwarding to a SIEM (syslog), export API and log export." },

            // Colonnes
            { "Score", "Score" }, { "Programme", "Program" }, { "Lancé par", "Parent" }, { "PID", "PID" }, { "Destination", "Destination" },
            { "Port", "Port" }, { "Signataire", "Signer" }, { "Vu depuis", "Seen since" }, { "Vue depuis", "Seen since" }, { "Raisons", "Reasons" },
            { "Heure", "Time" }, { "Niveau", "Level" }, { "Chemin", "Path" }, { "Processus", "Process" }, { "Ligne de commande", "Command line" },
            { "Élément", "Item" }, { "Détail", "Detail" }, { "Depuis / dernière fois", "Since / last time" }, { "Quand", "When" },
            { "Catégorie", "Category" }, { "Nom", "Name" }, { "Commande", "Command" }, { "Remarque", "Note" }, { "Règle", "Rule" },
            { "État", "State" }, { "Actuel", "Current" }, { "Attendu", "Expected" }, { "Compatibilité", "Compatibility" },
            { "Navigateur", "Browser" }, { "Extension", "Extension" }, { "Version", "Version" }, { "Permissions", "Permissions" },
            { "Type", "Type" }, { "Cible", "Target" }, { "Raison", "Reason" }, { "Date", "Date" }, { "Fichier d'origine", "Original file" },
            { "Taille", "Size" }, { "Source", "Source" }, { "Confiance", "Confidence" }, { "Entrées", "Entries" }, { "Mise à jour", "Updated" },
            { "Statut", "Status" },

            // Boutons, cases, menus
            { "Démarrer le service", "Start the service" }, { "◉ PANIQUE : couper Internet", "◉ PANIC: cut the Internet" },
            { "Journal du service", "Service log" }, { "Dossier des données", "Data folder" },
            { "Appliquer le profil recommandé", "Apply recommended profile" }, { "Appliquer le profil renforcé…", "Apply hardened profile…" },
            { "Appliquer la sélection", "Apply selection" }, { "Annuler la sélection", "Revert selection" }, { "Tout annuler", "Revert all" },
            { "Réévaluer", "Re-evaluate" }, { "Remettre les valeurs par défaut de Windows…", "Set Windows defaults back…" }, { "Débloquer la sélection", "Unblock selection" }, { "Tout débloquer", "Unblock all" }, { "Premiers réglages", "First-run setup" }, { "Bienvenue", "Welcome" }, { "Vérification", "Check" }, { "Apprentissage", "Learning" }, { "Qui prévenir", "Who to notify" }, { "Réponses automatiques", "Automatic responses" }, { "PREMIERS RÉGLAGES", "FIRST-RUN SETUP" }, { "EXPOSITION À SURVEILLER", "EXPOSURE TO WATCH" }, { "Pourquoi", "Why" }, { "Appareils", "Devices" }, { "Serveurs DHCP", "DHCP servers" }, { "Redirections UPnP", "UPnP redirections" }, { "Répondeurs", "Responders" }, { "Processus inconnu pour cet élément.", "Unknown process for this item." }, { "Chemin du programme inconnu pour cet élément.", "Unknown program path for this item." }, { "Tuer le processus {0} (PID {1}) ?", "Kill the process {0} (PID {1})?" }, { "Tuer {0} (PID {1}) et tous les processus qu'il a lancés ?", "Kill {0} (PID {1}) and every process it started?" }, { "Suspendre {0} (PID {1}) ? Il restera figé jusqu'à ce que vous le repreniez ou le tuiez.", "Suspend {0} (PID {1})? It will stay frozen until you resume or kill it." }, { "Reprendre {0} (PID {1}) ?", "Resume {0} (PID {1})?" }, { "Arrêter le programme et déplacer le fichier en quarantaine ?", "Stop the program and move the file to quarantine?" }, { "Couper ce programme du réseau (entrant et sortant) ?", "Cut this program off the network (incoming and outgoing)?" }, { "réponse", "response" }, { "Rediriger {0} vers 127.0.0.1 dans le fichier hosts ?", "Redirect {0} to 127.0.0.1 in the hosts file?" }, { "Les connexions en cours vers {0} seront coupées.", "Current connections to {0} will be cut." }, { "Bloquer au pare-feu toutes les connexions sortantes vers {0} ?", "Block every outgoing connection to {0} at the firewall?" }, { "Attention : une même IP peut servir à plusieurs sites (Cloudflare, Google…). La bloquer peut casser d'autres services.", "Careful: one IP address can serve several sites (Cloudflare, Google…). Blocking it may break other services." }, { "Retirer tous les blocages deR4Tizer (fichier hosts et pare-feu) ?", "Remove every deR4Tizer block (hosts file and firewall)?" }, { "Restaurer ce fichier dans le dossier de deR4Tizer (C:\\ProgramData\\deR4Tizer\\restaurations) plutôt qu'à son emplacement d'origine ?", "Restore this file to the deR4Tizer folder (C:\\ProgramData\\deR4Tizer\\restaurations) rather than to its original location?" }, { "Remettre ce fichier à son emplacement d'origine ?", "Put this file back in its original location?" }, { "Sélectionnez d'abord une ou plusieurs règles (Ctrl+clic).", "First select one or more rules (Ctrl+click)." }, { "Appliquer les règles du profil « recommandé » par la stratégie de groupe locale ?\n\nQuelques-unes changent l'usage du poste : le Bureau à distance est coupé (sauf s'il est activé sur ce poste : la règle est alors laissée de côté), un compte administrateur confirme chaque élévation sur le bureau sécurisé, et les partages réseau en accès invité (anciens NAS) ne sont plus accessibles.\n\nToutes sont réversibles (bouton Annuler).", "Apply the rules of the \"recommended\" profile through local group policy?\n\nA few of them change how the computer is used: Remote Desktop is turned off (unless it is enabled on this computer: that rule is then left out), an administrator account confirms each elevation on the secure desktop, and guest-access network shares (old NAS devices) can no longer be reached.\n\nAll of them can be reverted (Revert button)." }, { "Le profil « renforcé » peut gêner certains logiciels (voir la colonne Compatibilité).\n\nAppliquer quand même ?", "The \"hardened\" profile may hinder some software (see the Compatibility column).\n\nApply anyway?" }, { "Revenir aux valeurs d'origine pour les règles sélectionnées ?", "Go back to the original values for the selected rules?" }, { "Revenir aux valeurs d'origine pour toutes les règles « recommandé » et « renforcé » ?\n(La journalisation reste active.)", "Go back to the original values for every \"recommended\" and \"hardened\" rule?\n(Logging stays on.)" }, { "Caméra et micro", "Camera and microphone" }, { "Prise en main à distance", "Remote control" }, { "Ports ouverts", "Open ports" }, { "Exposition à Internet", "Internet exposure" }, { "Changements de règles", "Rule changes" }, { "Restaurer dans le dossier de deR4Tizer", "Restore to the deR4Tizer folder" },
            { "Bloquer la télémétrie…", "Block telemetry…" }, { "Bloquer", "Block" }, { "Restaurer la sélection", "Restore selection" },
            { "Mettre à jour maintenant", "Update now" },
            { "Masquer les entrées signées Microsoft / Windows", "Hide entries signed by Microsoft / Windows" },
            { "Bloquer automatiquement au pare-feu les IP de Spamhaus DROP et de Feodo Tracker", "Automatically block Spamhaus DROP and Feodo Tracker IPs at the firewall" },
            { "Suspendre automatiquement un programme qui touche aux fichiers leurres (rançongiciel)", "Automatically suspend a program that touches canary files (ransomware)" },
            { "Bloquer (nom dans le fichier hosts, sinon IP au pare-feu)", "Block (name in hosts file, otherwise IP at the firewall)" },
            { "Bloquer l'IP au pare-feu", "Block the IP at the firewall" }, { "Bloquer cette destination", "Block this destination" },
            { "Isoler ce programme du réseau", "Isolate this program from the network" }, { "Suspendre le processus", "Suspend the process" },
            { "Reprendre le processus", "Resume the process" }, { "Tuer le processus", "Kill the process" },
            { "Tuer le processus et ses enfants", "Kill the process and its children" },
            { "Tuer ce processus et toute sa descendance", "Kill this process and all its descendants" },
            { "Mettre le programme en quarantaine", "Quarantine the program" }, { "Mettre la cible en quarantaine", "Quarantine the target" },
            { "Ouvrir l'emplacement du programme", "Open program location" }, { "Ouvrir l'emplacement du fichier", "Open file location" },
            { "Copier", "Copy" }, { "Ouvrir", "Open" }, { "Quitter", "Quit" },
            { "Sélectionnez une alerte pour voir la technique d'attaque et quoi faire.", "Select an alert to see the attack technique and what to do." },
            { "L'interface reste dans la zone de notification. Le service, lui, tourne en permanence.",
              "The interface stays in the notification area. The service keeps running at all times." },

            // Événements (mini-SIEM)
            { "Événements", "Events" }, { "Rechercher", "Search" }, { "Toutes les sources", "All sources" }, { "Tous niveaux", "All levels" },
            { "1 heure", "1 hour" }, { "24 heures", "24 hours" }, { "7 jours", "7 days" }, { "30 jours", "30 days" }, { "Recherche…", "Searching…" },
            { "Incident", "Incident" }, { "Résumé", "Summary" }, { "Utilisateur", "User" }, { "Chercher cette valeur", "Search this value" },
            { "Sélectionnez un incident ou un événement pour voir le détail.", "Select an incident or an event to see the details." },
            { "Mini-SIEM local : sessions, comptes, processus, services, connexions, pare-feu et alertes, conservés 30 jours. Les règles de corrélation lèvent des incidents.",
              "Local mini-SIEM: logons, accounts, processes, services, connections, firewall and alerts, kept for 30 days. Correlation rules raise incidents." },

            // Trafic, réseau local, détection
            { "Trafic", "Traffic" }, { "Réseau local", "Local network" }, { "Détection", "Detection" },
            { "Analyse passive des paquets de ce PC depuis minuit. Pays d'enregistrement des adresses (registres Internet régionaux) ; les arcs montrent les échanges des 10 dernières secondes.",
              "Passive analysis of this PC's packets since midnight. Country where addresses are registered (regional Internet registries); arcs show exchanges in the last 10 seconds." },
            { "Pas encore de données de trafic (le service capture les paquets au démarrage).", "No traffic data yet (the service captures packets at startup)." },
            { "Reçu", "Received" }, { "Envoyé", "Sent" }, { "Destinations", "Destinations" }, { "Pays", "Country" }, { "Volume", "Volume" }, { "Programmes", "Programs" },
            { "Surveillance passive de la carte reliée à la box (même avec un VPN) : usurpation ARP, serveur DHCP pirate, empoisonnement LLMNR/NBNS (Responder). Un leurre interroge toutes les 10 minutes un nom qui n'existe pas : personne ne doit répondre.",
              "Passive monitoring of the adapter connected to the router (even with a VPN): ARP spoofing, rogue DHCP server, LLMNR/NBNS poisoning (Responder). A decoy queries a non-existent name every 10 minutes: nobody should answer." },
            { "Pas encore de données (le service analyse le réseau au démarrage).", "No data yet (the service analyses the network at startup)." },
            { "Adresse IP", "IP address" }, { "Première vue", "First seen" }, { "Dernière vue", "Last seen" },
            { "Appareils du réseau local", "Local network devices" }, { "Passerelle (box)", "Gateway (router)" }, { "Appareil", "Device" },
            { "Serveurs DHCP vus", "DHCP servers seen" }, { "Serveur DHCP", "DHCP server" }, { "Serveur DHCP PIRATE", "ROGUE DHCP server" },
            { "serveur de cette interface", "server of this interface" }, { "n'est pas le serveur de cette interface", "is not this interface's server" },
            { "Répondeurs LLMNR / NBNS / mDNS", "LLMNR / NBNS / mDNS responders" },
            { "IDS/IPS : règles au format Suricata (intégrées + fichiers .rules du dossier des règles, par exemple Emerging Threats Open). DPI : nom des sites TLS (SNI), empreintes des clients TLS (JA3, liste SSLBL d'abuse.ch), requêtes HTTP en clair et DNS.",
              "IDS/IPS: Suricata-format rules (built-in + .rules files in the rules folder, e.g. Emerging Threats Open). DPI: TLS site names (SNI), TLS client fingerprints (JA3, abuse.ch SSLBL list), cleartext HTTP and DNS requests." },
            { "Détections IDS", "IDS detections" }, { "Sessions TLS (SNI, JA3)", "TLS sessions (SNI, JA3)" }, { "Requêtes HTTP en clair", "Cleartext HTTP requests" },
            { "Requêtes DNS", "DNS requests" }, { "Empreintes JA3", "JA3 fingerprints" }, { "Dossier des règles", "Rules folder" },
            { "IPS : bloquer au pare-feu l'adresse distante des règles « drop » ou de priorité 1", "IPS: block at the firewall the remote address of \"drop\" or priority-1 rules" },
            { "Message", "Message" }, { "Bloqué", "Blocked" }, { "oui", "yes" }, { "Site (SNI)", "Site (SNI)" }, { "Hôte et chemin", "Host and path" },
            { "Nom demandé", "Requested name" }, { "Serveur DNS", "DNS server" }, { "Empreinte JA3", "JA3 fingerprint" }, { "Sessions", "Sessions" },

            // Accès aux données
            { "ACCÈS AUX DONNÉES", "DATA ACCESS" }, { "Autoriser un autre compte…", "Authorise another account…" }, { "Autoriser", "Authorise" },
            { "Les événements, sessions, alertes et appareils du réseau ne sont lisibles que par SYSTEM, les administrateurs et ces comptes :",
              "Events, sessions, alerts and network devices can only be read by SYSTEM, administrators and these accounts:" },
            { "Ces comptes peuvent lire l'historique de tous les comptes (alertes, événements, lignes de commande masquées).",
              "These accounts can read the history of every account (alerts, events, masked command lines)." },
            { "Comptes autorisés à lire les données", "Accounts allowed to read the data" },
            { "Nom du compte (par exemple : PC-ACCUEIL\\marie)", "Account name (for example: FRONT-DESK\\marie)" }, { "Compte introuvable.", "Account not found." },

            // Revue : listes, démarrage, colonnes
            { "Utiliser aussi les listes non commerciales ou aux conditions non vérifiées (usage personnel uniquement)",
              "Also use non-commercial or unverified-terms lists (personal use only)" },
            { "Masquer les entrées signées Microsoft / Windows (sauf commande suspecte)", "Hide entries signed by Microsoft / Windows (unless the command is suspicious)" },
            { "Signataire du programme", "Program signer" }, { "Licence", "Licence" },

            // Remontée des alertes
            { "REMONTÉE DES ALERTES (PRESTATAIRE, RÉFÉRENT)", "ALERT FORWARDING (IT PROVIDER, CONTACT PERSON)" },
            { "Envoie les alertes de ce poste à la personne qui s'en occupe, avec le « quoi faire ». Les alertes d'un quart de minute sont regroupées en un seul message, et un plafond par heure évite l'inondation.",
              "Sends this computer's alerts to the person in charge, with the \"what to do\". Alerts within 15 seconds are grouped into one message, and an hourly cap prevents flooding." },
            { "Messages par heure au plus", "Max messages per hour" },
            { "ntfy (application mobile ou de bureau, serveur public ou auto-hébergé)", "ntfy (mobile or desktop app, public or self-hosted server)" },
            { "Adresse du sujet", "Topic address" }, { "Jeton (facultatif)", "Token (optional)" },
            { "Microsoft Teams (webhook d'un flux de travail « publier dans un canal »)", "Microsoft Teams (\"post to a channel\" workflow webhook)" },
            { "Adresse du webhook", "Webhook address" }, { "E-mail (SMTP chiffré)", "E-mail (encrypted SMTP)" }, { "Sécurité", "Security" },
            { "Mot de passe", "Password" }, { "Expéditeur", "Sender" }, { "Destinataires", "Recipients" },
            { "Les adresses ntfy et Teams, le jeton et le mot de passe sont gardés à part, lisibles par les administrateurs seulement : laissez le champ vide pour conserver la valeur enregistrée, tapez « - » pour l'effacer.",
              "The ntfy and Teams addresses, the token and the password are stored separately, readable by administrators only: leave a field empty to keep the saved value, type \"-\" to clear it." },
            { "Enregistrer les notifications", "Save notifications" }, { "Envoyer un message de test", "Send a test message" },
            { "enregistrée", "saved" }, { "non renseignée", "not set" }, { "SITES IDENTIFIÉS", "SITES IDENTIFIED" }, { "DONNÉES NON PROTÉGÉES : RÉGLAGES IGNORÉS", "DATA NOT PROTECTED: SETTINGS IGNORED" },
            { "NOMS DES SITES INCONNUS (JOURNAL DNS INACTIF)", "SITE NAMES UNKNOWN (DNS LOG OFF)" },

            { "Adresses autorisées (SIEM)", "Allowed addresses (SIEM)" },

            { "VOL DE DONNÉES NON SURVEILLÉ (AUDIT INACTIF)", "DATA THEFT NOT MONITORED (AUDIT OFF)" },
            { "Couper Internet pour tous les programmes et fermer les connexions en cours ?\n\nÀ utiliser si vous pensez qu'un attaquant ou un rançongiciel est actif. Le réseau local reste accessible.\n\nLimite : les serveurs DNS et les serveurs de notification (ntfy, Teams, e-mail) restent joignables pour tous les programmes, pas seulement pour deR4Tizer ; un malware pourrait s'en servir pour faire sortir des données. Préférez un serveur ntfy auto-hébergé à ntfy.sh.",
              "Cut the Internet for all programs and close current connections?\n\nUse it if you think an attacker or ransomware is active. The local network stays reachable.\n\nLimitation: DNS servers and notification servers (ntfy, Teams, e-mail) remain reachable for all programs, not only deR4Tizer; malware could use them to send data out. Prefer a self-hosted ntfy server to ntfy.sh." },
            { "Conseil : un serveur ntfy auto-hébergé plutôt que ntfy.sh, que des malwares utilisent aussi pour faire sortir des données (il reste joignable en mode panique).",
              "Tip: a self-hosted ntfy server rather than ntfy.sh, which malware also uses to send data out (it remains reachable in panic mode)." },

            // Apprentissage, mise à jour, UPnP, exposition
            { "Ne plus alerter pour ce comportement", "No longer alert for this behaviour" },
            { "MODE APPRENTISSAGE ET EXCEPTIONS", "LEARNING MODE AND EXCEPTIONS" },
            { "Les premiers jours, les alertes non critiques sont notées en information et leur comportement est mémorisé (logiciel de caisse, outils du prestataire, scripts…). Ensuite, seul un comportement nouveau alerte. Les alertes critiques ne sont jamais adoucies. Clic droit sur une alerte : « Ne plus alerter pour ce comportement ».",
              "During the first days, non-critical alerts are recorded as information and their behaviour is learned (point-of-sale software, IT provider tools, scripts…). Afterwards, only new behaviour raises an alert. Critical alerts are never softened. Right-click an alert: \"No longer alert for this behaviour\"." },
            { "Terminer l'apprentissage", "End learning" }, { "Recommencer (7 jours)", "Restart (7 days)" }, { "Supprimer les exceptions", "Delete exceptions" },
            { "MISE À JOUR", "UPDATES" }, { "Manifeste", "Manifest" }, { "Rechercher maintenant", "Check now" },
            { "Installer automatiquement une version signée par la clé épinglée dans deR4Tizer (révocation vérifiée)", "Automatically install a version signed with the key pinned in deR4Tizer (revocation checked)" },
            { "Aucune exposition détectée", "No exposure detected" }, { "Rien relevé par les contrôles disponibles", "Nothing found by the available checks" }, { "Rien relevé, contrôles incomplets", "Nothing found, checks incomplete" }, { "PC EXPOSÉ À INTERNET", "PC EXPOSED TO THE INTERNET" },
            { "ni paquet venu d'Internet ces dernières 24 h, ni adresse publique, ni redirection UPnP de la box vers ce PC", "no packet from the Internet in the last 24 h, no public address, no UPnP redirection from the router to this PC" },
            { "Redirections de ports de la box (UPnP)", "Router port forwards (UPnP)" }, { "VERS CE PC", "TO THIS PC" }, { "Redirection", "Forward" },
            { "port interne", "internal port" }, { "active", "active" }, { "inactive", "inactive" },

            // Réglages
            { "LANGUE", "LANGUAGE" }, { "Langue de l'interface", "Interface language" },
            { "La langue s'applique au prochain lancement de l'interface.", "The language applies the next time the interface starts." },
            { "ENVOI DES ALERTES (SYSLOG)", "ALERT FORWARDING (SYSLOG)" },
            { "Envoyer les alertes à un serveur syslog / SIEM", "Send alerts to a syslog server / SIEM" },
            { "Serveur", "Server" }, { "Protocole", "Protocol" }, { "Format", "Format" }, { "Niveau minimal", "Minimum level" },
            { "JSON : en-tête RFC 5424 et détail en JSON. CEF : reconnu par la plupart des SIEM (Splunk, QRadar, Sentinel, Wazuh, Graylog…).",
              "JSON: RFC 5424 header with JSON detail. CEF: understood by most SIEMs (Splunk, QRadar, Sentinel, Wazuh, Graylog…)." },
            { "API D'EXPORT (HTTP, LECTURE SEULE)", "EXPORT API (HTTP, READ-ONLY)" },
            { "Activer l'API d'export", "Enable the export API" },
            { "Accessible depuis le réseau local (sinon cet ordinateur seulement)", "Reachable from the local network (otherwise this computer only)" },
            { "Afficher le jeton", "Show token" }, { "Nouveau jeton", "New token" },
            { "Chaque requête doit porter l'en-tête « Authorization: Bearer <jeton> ». Routes : /api/v1/alertes, /connexions, /exposition, /baseline, /regles-parefeu, /blocages, /journal.",
              "Every request must carry the header \"Authorization: Bearer <token>\". Routes: /api/v1/alertes, /connexions, /exposition, /baseline, /regles-parefeu, /blocages, /journal." },
            { "EXPORT DES JOURNAUX", "LOG EXPORT" }, { "Exporter les alertes…", "Export alerts…" }, { "Exporter le journal du service…", "Export service log…" },
            { "Enregistrer", "Save" }, { "Tester l'envoi", "Send test" },
            { "Remplacer le jeton ? Les outils qui utilisent l'ancien devront être mis à jour.", "Replace the token? Tools using the old one will have to be updated." },
            { "Réglages enregistrés.", "Settings saved." },
            { "Indiquez le serveur syslog.", "Enter the syslog server." },

            // État des collectes (phase 3.4)
            { "1 COLLECTE INDISPONIBLE", "1 COLLECTION UNAVAILABLE" }, { "{0} COLLECTES INDISPONIBLES", "{0} COLLECTIONS UNAVAILABLE" },
            { "CAM / MIC : COLLECTE INDISPONIBLE", "CAM / MIC: COLLECTION UNAVAILABLE" }, { "DEFENDER : ÉTAT ILLISIBLE", "DEFENDER: STATUS UNREADABLE" },
            { "{0} détection(s) sans collecte (détail : page Alertes)", "{0} detection(s) without collection (details: Alerts page)" },
            { "Aucune alerte.", "No alerts." },
            { "Aucune alerte, mais {0} détection ne peut pas se déclencher : {1}.", "No alerts, but {0} detection cannot trigger: {1}." },
            { "Aucune alerte, mais {0} détections ne peuvent pas se déclencher : {1}.", "No alerts, but {0} detections cannot trigger: {1}." },
            { "Aucune alerte, mais l'état du service est illisible : rien ne prouve que la surveillance fonctionne.", "No alerts, but the service status is unreadable: nothing shows that monitoring works." },
            { "Aucune alerte (état des collectes non publié par ce service).", "No alerts (collection status not published by this service)." },
            { "manque", "missing" }, { " ou ", " or " }, { "RÈGLE", "RULE" }, { "collecte présumée", "presumed collection" },
            { "pas encore lue", "not read yet" }, { "désactivée", "disabled" }, { "partielle", "partial" }, { "indisponible", "unavailable" },
            { "conséquence inconnue", "unknown consequence" }, { "Désactivé par réglage", "Disabled by a setting" },
            { "DEFENDER : LECTURE EN COURS", "DEFENDER: READING" },
            { "Aucune alerte, état illisible ↓", "No alerts, status unreadable ↓" },
            { "Aucune alerte, {0} détection muette ↓", "No alerts, {0} silent detection ↓" },
            { "Aucune alerte, {0} détections muettes ↓", "No alerts, {0} silent detections ↓" },
            { "connexions réseau non vues", "network connections not seen" }, { "programmes en cours non listés", "running programs not listed" },
            { "programmes très brefs vus seulement par WMI (PRC-001 à PRC-005 dégradées)", "very short-lived programs seen only through WMI (PRC-001 to PRC-005 degraded)" },
            { "créations de programmes non vues", "program starts not seen" }, { "domaines contactés non vus", "contacted domains not seen" },
            { "détections et réglages de Defender non vus", "Defender detections and settings not seen" }, { "état de Defender inconnu", "Defender status unknown" },
            { "ouvertures de session et accès aux fichiers non vus", "logons and file access not seen" }, { "accès aux données sensibles non vus", "sensitive data access not seen" },
            { "services et pilotes installés non vus", "installed services and drivers not seen" }, { "changements du pare-feu non vus", "firewall changes not seen" },
            { "paquets entrants non vus", "incoming packets not seen" }, { "démarrages automatiques non vus", "autostart entries not seen" },
            { "réglages de sécurité non vérifiés", "security settings not checked" }, { "adresses malveillantes connues non reconnues", "known malicious addresses not recognised" },
            { "domaines malveillants connus non reconnus", "known malicious domains not recognised" }, { "pilotes vulnérables non reconnus", "vulnerable drivers not recognised" },
            { "chiffrement par un rançongiciel non repéré par les leurres", "ransomware encryption not caught by the decoys" },
            { "extensions de navigateur non vues", "browser extensions not seen" }, { "usage de la caméra et du micro non vu", "camera and microphone use not seen" },
            { "trafic non analysé (modules expérimentaux)", "traffic not analysed (experimental modules)" }, { "réseau local non analysé (module expérimental)", "local network not analysed (experimental module)" },
        };
    }
}

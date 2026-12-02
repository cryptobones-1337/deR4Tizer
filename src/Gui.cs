// deR4Tizer.exe : interface qui affiche les connexions, les alertes, la vie privée, le démarrage
// automatique, les blocages et les listes de menaces du service.
// Tourne sans droits admin (lecture des fichiers d'état) ; chaque action de blocage relance
// l'exécutable en administrateur avec --commande, qui transmet la demande au service.
//   deR4Tizer.exe            ouvre la fenêtre
//   deR4Tizer.exe --cache    démarre directement dans la zone de notification (démarrage de session)
//   deR4Tizer.exe --cache --relance    idem, lancé par la tâche planifiée de relance : aucune invite
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace DeR4Tizer
{
    // Actions des pages Blocages, Quarantaine et Menaces (U5a) : mêmes commandes et mêmes questions dans les deux
    // interfaces. Ce qu'une question montre est neutralisé ; la commande garde la valeur lue
    public static class ActionsProtection
    {
        public static void Debloquer(Blocage b)
        {
            if (b == null) return;
            Canal.Executer(new Commande { Action = "debloquer", Type = b.Type, Cible = b.Cible });
        }

        public static bool ToutDebloquer()
        {
            if (MessageBox.Show(L.T("Retirer tous les blocages deR4Tizer (fichier hosts et pare-feu) ?"), "deR4Tizer",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return false;
            Canal.Executer(new Commande { Action = "toutDebloquer" });
            return true;
        }

        // Repli : si la restauration à l'emplacement d'origine est refusée (le propriétaire n'a pas de session ouverte,
        // emplacement du système), le service restaure dans son propre dossier
        public static bool Restaurer(ElementQuarantaine q, bool repli)
        {
            if (q == null) return false;
            string question = repli
                ? L.T("Restaurer ce fichier dans le dossier de deR4Tizer (C:\\ProgramData\\deR4Tizer\\restaurations) plutôt qu'à son emplacement d'origine ?") + "\n\n" + Canal.Visible(q.CheminOrigine)
                : L.T("Remettre ce fichier à son emplacement d'origine ?") + "\n\n" + Canal.Visible(q.CheminOrigine);
            if (MessageBox.Show(question, "deR4Tizer", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return false;
            Canal.Executer(new Commande { Action = repli ? "restaurerRepli" : "restaurer", Cible = q.Id });
            return true;
        }

        // Un fichier du service est-il vraiment absent ? File.Exists rend faux aussi quand l'accès est refusé : absent
        // seulement si le dossier se liste sans lui, sinon « illisible » (même règle qu'ActionsReponses.Lire, relecture de
        // #121 ; audit de #142, S142-01). Dossier de données inexistant : absent (rien n'est encore enregistré)
        public static bool Absent(string nom)
        {
            try
            {
                if (File.Exists(Path.Combine(Commun.Dossier, nom))) return false;
                return !Directory.EnumerateFiles(Commun.Dossier, nom).Any();
            }
            catch (DirectoryNotFoundException) { return true; }
            catch { return false; }
        }

        public static void MajMenaces() { Canal.Executer(new Commande { Action = "majMenaces" }); }

        // Filtrage par nom de domaine (PR 7.5b). Activation : la question dit ce qui change (Canal la pose lui-même dans
        // une interface élevée) ; catégories et autorisations : mêmes commandes que le service
        public static bool Filtrage(bool activer)
        {
            var c = new Commande { Action = "filtrage", Valeur = activer ? "on" : "off" };
            if (!Canal.ConfirmeraLui(c) && MessageBox.Show(Canal.Decrire(c) + "\n\n" + (L.En ? "Continue?" : "Continuer ?"), "deR4Tizer",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return false;
            Canal.Executer(c);
            return true;
        }

        public static bool FiltrageAmont(string cle)
        {
            var c = new Commande { Action = "filtrageAmont", Valeur = cle };
            if (!Canal.ConfirmeraLui(c) && MessageBox.Show(Canal.Decrire(c) + "\n\n" + (L.En ? "Continue?" : "Continuer ?"), "deR4Tizer",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return false;
            Canal.Executer(c);
            return true;
        }

        public static void FiltrageCategories(string valeur) { Canal.Executer(new Commande { Action = "filtrageCategories", Valeur = valeur ?? "" }); }
        public static void FiltrageAutoriser(string nom) { Canal.Executer(new Commande { Action = "filtrageAutoriser", NomDns = nom }); }
        public static void FiltrageRetirer(string nom) { Canal.Executer(new Commande { Action = "filtrageRetirer", NomDns = nom }); }

        // Baseline (U5b) : mêmes questions et même commande que les boutons d'aujourd'hui, pour les deux interfaces
        public const string QuestionRecommande = "Appliquer les règles du profil « recommandé » par la stratégie de groupe locale ?\n\nQuelques-unes changent l'usage du poste : le Bureau à distance est coupé (sauf s'il est activé sur ce poste : la règle est alors laissée de côté), un compte administrateur confirme chaque élévation sur le bureau sécurisé, et les partages réseau en accès invité (anciens NAS) ne sont plus accessibles.\n\nToutes sont réversibles (bouton Annuler).";
        public const string QuestionRenforce = "Le profil « renforcé » peut gêner certains logiciels (voir la colonne Compatibilité).\n\nAppliquer quand même ?";
        public const string QuestionAnnulerRegles = "Revenir aux valeurs d'origine pour les règles sélectionnées ?";
        public const string QuestionToutAnnuler = "Revenir aux valeurs d'origine pour toutes les règles « recommandé » et « renforcé » ?\n(La journalisation reste active.)";

        // Seules les trois opérations d'aujourd'hui ; une règle à appliquer ou à annuler doit être désignée
        public static bool Baseline(string operation, string cible, string question)
        {
            if (operation != "appliquer" && operation != "annuler" && operation != "evaluer") return false;
            if (operation != "evaluer" && string.IsNullOrEmpty(cible))
            {
                MessageBox.Show(L.T("Sélectionnez d'abord une ou plusieurs règles (Ctrl+clic)."), "deR4Tizer", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return false;
            }
            // Les questions sont des constantes françaises, traduites ici (relecture de #143, constat 5)
            if (question != null && MessageBox.Show(L.T(question), "deR4Tizer : baseline", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return false;
            Canal.Executer(new Commande { Action = "baseline", Valeur = operation, Cible = cible });
            return true;
        }

        // Valeurs par défaut de Windows des sous-catégories d'audit citées par SAN-016 (R-5) : aperçu du service d'abord, puis
        // la liste lue confirmée et appliquée par Canal.DefautsWindows, dans l'interface élevée ou l'assistant élevé
        public static bool BaselineDefauts()
        {
            Canal.Executer(Canal.ApercuDefauts());
            return true;
        }

        public static readonly string[] Reglages = { "BlocageAutoMenaces", "ReponseAutoRancongiciel", "ListesRestreintes" };

        // Commande de réglage, liste fermée ; la même sert à la confirmation de l'assistant (audit de #152, S152-01)
        public static Commande CommandeReglage(string reglage, bool valeur)
        {
            if (Array.IndexOf(Reglages, reglage) < 0) return null;
            return new Commande { Action = "config", Cible = reglage, Valeur = valeur ? "true" : "false" };
        }

        public static void ChangerReglage(string reglage, bool valeur)
        {
            var c = CommandeReglage(reglage, valeur);
            if (c != null) Canal.Executer(c);
        }

        // config.json : absent, ce sont les valeurs par défaut (celles du service) ; présent mais illisible, l'état est
        // inconnu et aucun réglage n'est offert (audit de #139, S139-02 : on ne montre pas un défaut comme s'il était lu)
        public static Config LireConfig(out bool illisible)
        {
            illisible = false;
            if (Absent("config.json")) return new Config();
            var c = Commun.Lire<Config>("config.json");
            illisible = c == null;
            return c;
        }
    }

    // Une alerte ne porte que le PID et son heure (yyyy-MM-dd HH:mm:ss, heure locale du service), pas l'heure de création
    // du processus : suspendre ou tuer depuis une alerte ancienne viserait le programme qui porte ce PID aujourd'hui
    // (relecture de #136, remarque 5). Décisions pures, testées par tests\rendu-pilote.ps1
    public static class PidAlerte
    {
        public static DateTime? Lancement(long? filetime)
        {
            if (!filetime.HasValue || filetime.Value <= 0) return null;
            try { return DateTime.FromFileTime(filetime.Value); } catch (ArgumentOutOfRangeException) { return null; }
        }

        // Vrai seulement si les deux heures sont lues et que le processus a démarré après l'alerte (marge de 2 s : l'heure
        // de l'alerte est à la seconde). Une heure illisible ne refuse rien : la confirmation élevée montre l'identité
        public static bool Posterieur(string heureAlerte, DateTime? lancement)
        {
            DateTime h;
            if (!lancement.HasValue || !DateTime.TryParseExact(heureAlerte ?? "", "yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeLocal, out h)) return false;
            return lancement.Value > h.AddSeconds(2);
        }

        public static string Ligne(string heureAlerte, DateTime? lancement)
        {
            return L.T("Alerte levée le") + " " + Canal.Visible(string.IsNullOrEmpty(heureAlerte) ? "?" : heureAlerte) + "\n"
                + L.T("Processus qui porte ce PID lancé le") + " " + (lancement.HasValue ? lancement.Value.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture) : L.T("illisible"));
        }

        public static string Refus()
        {
            return L.T("Le processus qui porte ce PID a été lancé après l'alerte : ce n'est pas le programme de l'alerte. Rien n'est envoyé.");
        }
    }

    static class Canal
    {
        public static bool EstAdmin()
        {
            return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        }

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetNamedPipeServerProcessId(IntPtr tube, out uint pid);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr OpenSCManager(string machine, string base_, uint acces);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr OpenService(IntPtr gestionnaire, string nom, uint acces);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool QueryServiceStatusEx(IntPtr service, int niveau, byte[] tampon, int taille, out int requis);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("advapi32.dll")]
        static extern bool CloseServiceHandle(IntPtr h);

        // PID du service deR4Tizer (SERVICE_STATUS_PROCESS.dwProcessId), 0 s'il est arrêté ou introuvable
        static uint PidService()
        {
            IntPtr scm = OpenSCManager(null, null, 0x0001), svc = IntPtr.Zero;
            try
            {
                if (scm == IntPtr.Zero) return 0;
                svc = OpenService(scm, Commun.NomService, 0x0004);
                if (svc == IntPtr.Zero) return 0;
                var t = new byte[36];
                int requis;
                return QueryServiceStatusEx(svc, 0, t, t.Length, out requis) ? BitConverter.ToUInt32(t, 28) : 0;
            }
            finally
            {
                if (svc != IntPtr.Zero) CloseServiceHandle(svc);
                if (scm != IntPtr.Zero) CloseServiceHandle(scm);
            }
        }

        // Lecture de la réponse bornée (durcissement du canal) : un service bloqué ne fige pas l'interface sans fin.
        // Large : certaines commandes (listes, quarantaine, mode panique) prennent plusieurs dizaines de secondes
        const int DELAI_REPONSE = 120000;

        public static Reponse Envoyer(Commande c)
        {
            try
            {
                // Niveau Identification : le service lit le jeton de la connexion pour identifier le client, sans
                // pouvoir agir avec (durcissement du canal). Lecture et écriture des données seulement (audit A-1-4) :
                // le sens « InOut » demanderait GENERIC_WRITE, que les droits du tube refusent (il donnerait le droit
                // de créer une instance du tube)
                using (var tube = new NamedPipeClientStream(".", Commun.NomPipe, PipeAccessRights.ReadData | PipeAccessRights.WriteData, PipeOptions.None, TokenImpersonationLevel.Identification, HandleInheritability.None))
                {
                    tube.Connect(3000);
                    // Le serveur du tube doit être le processus du service : un programme qui aurait pris le nom du
                    // canal ne reçoit rien (pas même la commande)
                    uint serveur;
                    uint service = PidService();
                    if (!GetNamedPipeServerProcessId(tube.SafePipeHandle.DangerousGetHandle(), out serveur) || service == 0 || serveur != service)
                        return new Reponse { Ok = false, Message = L.En
                            ? "The command channel is not held by the deR4Tizer service (possible impersonation): command not sent."
                            : "Le canal de commandes n'est pas tenu par le service deR4Tizer (usurpation possible) : commande non envoyée." };
                    var ecrivain = new StreamWriter(tube, new UTF8Encoding(false)) { AutoFlush = true };
                    ecrivain.WriteLine(Commun.Json().Serialize(c));
                    var lecture = new StreamReader(tube, Encoding.UTF8).ReadLineAsync();
                    if (!lecture.Wait(DELAI_REPONSE))
                        return new Reponse { Ok = false, Message = L.En
                            ? "The deR4Tizer service did not answer in time: the command may still be running, check its result before trying again."
                            : "Le service deR4Tizer n'a pas répondu à temps : la commande est peut-être encore en cours, vérifiez son résultat avant de réessayer." };
                    return Commun.Json().Deserialize<Reponse>(lecture.Result);
                }
            }
            catch (System.TimeoutException) { return new Reponse { Ok = false, Message = "Le service deR4Tizer ne répond pas. Est-il démarré ?" }; }
            catch (UnauthorizedAccessException) { return new Reponse { Ok = false, Message = "Accès refusé : droits administrateur requis." }; }
            catch (Exception e) { return new Reponse { Ok = false, Message = e.Message }; }
        }

        // Envoie la commande, en passant par une copie de l'interface lancée en administrateur si besoin.
        // La commande (qui peut contenir un mot de passe) passe par un fichier de commande du profil (la copie élevée
        // ne l'efface pas : elle n'efface rien, audit AUD6-01) :
        // jamais par la ligne de commande, que l'audit des processus (4688) et les SIEM enregistrent.
        public static void Executer(Commande c)
        {
            if (EstAdmin())
            {
                // Valeurs par défaut de Windows (R-5) : aperçu, puis confirmation de la liste lue
                if (EstApercuDefauts(c)) { DefautsWindows(); return; }
                // Isolation : la confirmation détaillée montre le chemin réel, aussi à un administrateur (relecture de #120, D2)
                if (ActionSurProcessus(c) || c.Action == "isolerProgramme")
                {
                    try { PreparerIdentite(c); }
                    catch (Exception e) { MessageBox.Show(e.Message, "deR4Tizer", MessageBoxButtons.OK, MessageBoxIcon.Error); return; }
                    using (var fenetre = FenetreConfirmation(TitreConfirmation(c, L.En), Decrire(c), L.En))
                        if (fenetre.ShowDialog() != DialogResult.Yes) return;
                }
                // Réglages qui changent la détection ou la réponse automatique : confirmés aussi par un administrateur, comme
                // le fait la copie élevée pour un compte standard (audit de #152, S152-02)
                else if (ConfirmeEnAdministrateur(c))
                {
                    using (var fenetre = FenetreConfirmation(TitreConfirmation(c, L.En), Decrire(c), L.En))
                        if (fenetre.ShowDialog() != DialogResult.Yes) return;
                }
                Afficher(Envoyer(c));
                return;
            }
            string dossier = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "deR4Tizer");
            string fichier = Path.Combine(dossier, "commande-" + Guid.NewGuid().ToString("N") + ".json");
            try
            {
                Directory.CreateDirectory(dossier);
                File.WriteAllText(fichier, Commun.Json().Serialize(c), new UTF8Encoding(false));
                // Langue de cette interface passée à l'assistant élevé : il tourne sous un autre compte ou une autre élévation,
                // dont la culture n'est pas celle de l'utilisateur (constat T-17)
                var p = Process.Start(new ProcessStartInfo(Application.ExecutablePath, "--commande-fichier \"" + fichier + "\" --langue " + (L.En ? "en" : "fr"))
                {
                    Verb = "runas", UseShellExecute = true
                });
                if (p != null) p.WaitForExit();
            }
            catch (Win32Exception e)
            {
                if (e.NativeErrorCode != 1223) MessageBox.Show(e.Message, "deR4Tizer", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                try { File.Delete(fichier); } catch { }
            }
        }

        // Fichier de commande écrit par Executer : %LOCALAPPDATA%\deR4Tizer\commande-<32 hexadécimaux>.json de l'utilisateur
        // qui a lancé l'assistant, aucun dossier du chemin ni le fichier n'étant un point d'analyse (lien, jonction). La
        // chaîne est jugée seule AVANT tout accès disque : un chemin réseau (\\hôte\…, WebDAV, lecteur mappé) ouvert ici
        // authentifierait l'administrateur auprès de l'hôte, son NetNTLMv2 étant alors capturable (audit du 2026-11-23, A-1-1)
        public static bool FichierDeCommande(string chemin)
        {
            try
            {
                if (!CheminDeCommandeAccepte(chemin, DossiersDeCommande(), LecteurFixe)) return false;
                // Dossiers lus de la racine vers le fichier, sans être suivis, puis le fichier lui-même
                if (ParentPointAnalyse(chemin)) return false;
                var f = new FileInfo(chemin);
                if ((f.Attributes & FileAttributes.ReparsePoint) != 0) return false;
                return f.Exists;
            }
            catch { return false; }
        }

        // Décision pure, sur la chaîne seule (aucun accès disque) : lettre de lecteur local fixe, dossier égal à l'un des
        // dossiers attendus (casse ignorée), nom commande-<32 hexadécimaux>.json. Refusés : \\hôte\…, \\?\…, \\.\…, « / »,
        // « .. », flux nommé (« : » après la lettre), guillemet, caractère de contrôle
        public static bool CheminDeCommandeAccepte(string chemin, IEnumerable<string> dossiersAttendus, Func<char, bool> lecteurFixe)
        {
            if (!CheminLocalFixeTexte(chemin, lecteurFixe)) return false;
            int i = chemin.LastIndexOf('\\');
            string dossier = chemin.Substring(0, i), nom = chemin.Substring(i + 1);
            if (!nom.StartsWith("commande-", StringComparison.Ordinal) || !nom.EndsWith(".json", StringComparison.Ordinal) || nom.Length != "commande-".Length + 32 + ".json".Length) return false;
            foreach (char x in nom.Substring(9, 32)) if (!((x >= '0' && x <= '9') || (x >= 'a' && x <= 'f'))) return false;
            return dossiersAttendus != null && dossiersAttendus.Any(d => !string.IsNullOrEmpty(d) && CheminLocalFixeTexte(d, lecteurFixe)
                && string.Equals(d.TrimEnd('\\'), dossier, StringComparison.OrdinalIgnoreCase));
        }

        // Chemin « X:\… » sur un lecteur local fixe, jugé sur la chaîne et le type du lecteur (GetDriveType, qui ne contacte
        // aucun hôte) : ni « \\ » (UNC, \\?\, \\.\, WebDAV), ni lecteur réseau, amovible ou absent, ni « / », « .. », flux
        // nommé, guillemet ou caractère de contrôle (audit du 2026-11-23, A-1-1 et A-5-2)
        public static bool CheminLocalFixeTexte(string chemin, Func<char, bool> lecteurFixe)
        {
            if (string.IsNullOrEmpty(chemin) || chemin.Length < 4 || chemin.Length > 32000) return false;
            char l = char.ToUpperInvariant(chemin[0]);
            if (l < 'A' || l > 'Z' || chemin[1] != ':' || chemin[2] != '\\') return false;
            if (chemin.IndexOf(':', 2) >= 0 || chemin.IndexOf('/') >= 0 || chemin.IndexOf('"') >= 0 || chemin.Any(char.IsControl)) return false;
            if (chemin.Substring(3).Split('\\').Any(p => p == ".." || p == ".")) return false;
            return lecteurFixe != null && lecteurFixe(l);
        }

        public static bool LecteurFixe(char lettre)
        {
            try { return new DriveInfo(lettre + ":\\").DriveType == DriveType.Fixed; } catch { return false; }
        }

        // Chemin local fixe, lecteur lu ici (EmplacementDe, A-5-2)
        public static bool CheminLocalFixe(string chemin) { return CheminLocalFixeTexte(chemin, LecteurFixe); }

        // Explorateur par son chemin complet, jamais cherché dans le dossier courant ni le PATH (audit du 2026-11-23, A-5-3)
        public static string Explorateur() { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"); }

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool WTSQuerySessionInformationW(IntPtr serveur, int session, int classe, out IntPtr tampon, out int octets);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("wtsapi32.dll")]
        static extern void WTSFreeMemory(IntPtr p);

        static string InfoSession(int session, int classe)
        {
            IntPtr t; int n;
            if (!WTSQuerySessionInformationW(IntPtr.Zero, session, classe, out t, out n) || t == IntPtr.Zero) return null;
            try { return Marshal.PtrToStringUni(t); } finally { WTSFreeMemory(t); }
        }

        // Dossiers où l'interface écrit un fichier de commande : celui du compte qui exécute l'assistant (administrateur qui
        // élève sa propre interface), et celui de l'utilisateur de la session (compte standard qui a tapé le mot de passe
        // d'un autre compte : l'assistant tourne alors sous ce compte, avec son propre profil). Le profil de l'utilisateur
        // de la session est lu dans le registre (ProfileList), jamais sur le disque, et son dossier attendu est toujours
        // <profil>\AppData\Local\deR4Tizer : si cet utilisateur a redirigé son %LOCALAPPDATA% ailleurs, son fichier n'est dans
        // aucun dossier attendu et il est refusé (échec fermé). Le dossier du compte qui exécute l'assistant suit, lui, la
        // redirection éventuelle (GetFolderPath) ; comme tout dossier attendu, il n'est retenu que sur un lecteur local fixe
        // (CheminDeCommandeAccepte), jamais sur un chemin réseau
        public static List<string> DossiersDeCommande()
        {
            // DoNotVerify : le dossier n'est pas interrogé pour calculer son nom (audit de #307, S307-01 : sans cette option,
            // GetFolderPath vérifie l'existence du dossier, que HKCU peut rediriger vers un partage sans élévation)
            var d = new List<string> { Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify), "deR4Tizer") };
            try
            {
                int session = Process.GetCurrentProcess().SessionId;
                string nom = InfoSession(session, 5), domaine = InfoSession(session, 7); // WTSUserName, WTSDomainName
                if (!string.IsNullOrEmpty(nom))
                {
                    var sid = (SecurityIdentifier)new NTAccount(domaine ?? "", nom).Translate(typeof(SecurityIdentifier));
                    using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid.Value))
                    {
                        string profil = k == null ? null : k.GetValue("ProfileImagePath") as string;
                        if (!string.IsNullOrEmpty(profil)) d.Add(profil.TrimEnd('\\') + @"\AppData\Local\deR4Tizer");
                    }
                }
            }
            catch { }
            return d;
        }

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint acces, bool heriter, int pid);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetProcessTimes(IntPtr h, out long creation, out long fin, out long noyau, out long utilisateur);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool QueryFullProcessImageName(IntPtr h, int drapeaux, StringBuilder chemin, ref int taille);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr h);

        // Commandes confirmées aussi dans une interface déjà élevée : réglages des réponses automatiques, de l'IPS et des
        // listes (config), apprentissage (audit de #152, S152-02) ; levée d'un blocage (non reposé 7 jours), syslog et API
        // (reglages), destinations et secrets des alertes (notifications), mise à jour (majConfig), droit de lecture d'un
        // compte (autoriserLecteur) (audit de #153, S153-01) ; exception durable sur un comportement (S153-02) ; message de
        // test des notifications, que le service applique comme « notifications » avant d'envoyer (relecture et audit de
        // #154, constat 1, S154-01). Une page qui
        // pose sa propre question avant l'une d'elles la saute quand Canal la confirmera (ConfirmeraLui : une seule fenêtre,
        // relecture de #153, constat 1). Les autres ont déjà leur question dans les pages, ou protègent,
        // ou ne font que tester : pas de seconde fenêtre
        static readonly string[] ConfirmeesEnAdministrateur = { "config", "apprentissage", "debloquer", "reglages", "notifications", "testerNotifications", "majConfig", "autoriserLecteur", "exception",
            // Filtrage par nom de domaine (phase 7, PR 7.5b ; audit de #160, #164, #165 : à confirmer avec l'interface)
            "filtrage", "filtrageCategories", "filtrageAutoriser", "filtrageRetirer", "filtrageAmont" };

        public static bool ConfirmeEnAdministrateur(Commande c)
        {
            return c != null && Array.IndexOf(ConfirmeesEnAdministrateur, c.Action) >= 0;
        }

        // Canal montrera lui-même la confirmation détaillée de cette commande (interface élevée) : la page saute sa question
        public static bool ConfirmeraLui(Commande c) { return EstAdmin() && ConfirmeEnAdministrateur(c); }

        // Valeurs par défaut de Windows (R-5). L'aperçu ne pose rien : les deux chemins administrateur (interface élevée,
        // assistant élevé) l'envoient sans question, puis confirment la liste lue par le service avant de l'appliquer
        public static Commande ApercuDefauts() { return new Commande { Action = "baseline", Valeur = "defautsApercu" }; }

        public static bool EstApercuDefauts(Commande c) { return c != null && c.Action == "baseline" && c.Valeur == "defautsApercu" && string.IsNullOrEmpty(c.Cible); }

        // Application : exactement la liste de l'aperçu, dans son ordre ; le service la recalcule et refuse si elle a changé
        public static Commande CommandeDefauts(List<DefautAudit> liste)
        {
            return new Commande { Action = "baseline", Valeur = "defautsAppliquer", Cible = string.Join(",", (liste ?? new List<DefautAudit>()).Where(d => d != null).Select(d => d.Nom ?? "")) };
        }

        public static string TexteAudit(int v, bool en)
        {
            switch (v)
            {
                case 0: return en ? "none" : "aucun";
                case 1: return en ? "success" : "succès";
                case 2: return en ? "failure" : "échec";
                case 3: return en ? "success and failure" : "succès et échec";
                default: return "?";
            }
        }

        // Confirmation (décision pure, testée par tests\rendu-pilote.ps1) : chaque sous-catégorie, sa valeur lue et celle qui
        // sera posée ; noms venus du service neutralisés
        public static string DecrireDefauts(List<DefautAudit> liste, bool en)
        {
            var s = new StringBuilder(en ? "Set these audit sub-categories back to the Windows defaults (values measured on Windows 11):"
                                         : "Remettre ces sous-catégories d'audit aux valeurs par défaut de Windows (valeurs mesurées sur Windows 11) :");
            foreach (var d in (liste ?? new List<DefautAudit>()).Where(d => d != null))
                s.Append("\n  • " + Visible(d.Nom) + " : " + TexteAudit(d.Lue, en) + " → " + TexteAudit(d.Posee, en));
            s.Append(en ? "\n\nOnly sub-categories read at 0 are listed; any other value is left as it is. If the list has changed in the meantime, nothing is set. deR4Tizer does not undo this, and uninstalling leaves these values; to change them: auditpol /set, as an administrator."
                        : "\n\nSeules les sous-catégories lues à 0 sont listées ; toute autre valeur est laissée telle quelle. Si la liste a changé entre-temps, rien n'est posé. deR4Tizer ne revient pas en arrière, et la désinstallation laisse ces valeurs ; pour les changer : auditpol /set, en administrateur.");
            return s.ToString();
        }

        // Aperçu (aucune écriture), confirmation de la liste lue, puis application de cette liste seule. 0 : application lancée
        public static int DefautsWindows()
        {
            var r = Envoyer(ApercuDefauts());
            if (r == null || !r.Ok || r.Liste == null || r.Liste.Count == 0)
            {
                Afficher(r ?? new Reponse { Ok = false, Message = L.En ? "No answer from the service." : "Aucune réponse du service." });
                return 1;
            }
            var c = CommandeDefauts(r.Liste);
            using (var fenetre = FenetreConfirmation(TitreConfirmation(c, L.En), DecrireDefauts(r.Liste, L.En), L.En))
                if (fenetre.ShowDialog() != DialogResult.Yes) return 1;
            var r2 = Envoyer(c);
            if (r2 == null)
            {
                Afficher(new Reponse { Ok = false, Message = L.En ? "No answer from the service." : "Aucune réponse du service." });
                return 1;
            }
            Afficher(r2);
            return r2.Ok ? 0 : 1;
        }

        // Nom lisible d'un réglage de la commande « config » (relecture de #152, remarque R8) ; inconnu : nom neutralisé
        public static string NomReglage(string cible)
        {
            bool en = L.En;
            switch (cible ?? "")
            {
                case "BlocageAutoMenaces": return en ? "automatic firewall block of Spamhaus DROP and Feodo Tracker addresses" : "blocage automatique au pare-feu des adresses Spamhaus DROP et Feodo Tracker";
                case "ReponseAutoRancongiciel": return en ? "automatic suspension of a program that touches the decoy files" : "suspension automatique d'un programme qui touche aux fichiers leurres";
                case "ListesRestreintes": return en ? "non-commercial threat lists or lists with unverified terms (personal use only)" : "listes de menaces non commerciales ou aux conditions non vérifiées (usage personnel uniquement)";
                case "Ips": return en ? "intrusion prevention (IPS): firewall block without confirmation, lifted after 24 h" : "prévention d'intrusion (IPS) : blocage au pare-feu sans confirmation, levé après 24 h";
                default: return Visible(cible);
            }
        }

        static bool ActionSurProcessus(Commande c)
        {
            return c.Action == "tuer" || c.Action == "tuerChaine" || c.Action == "suspendre" || c.Action == "reprendre";
        }

        // Heure de création d'un processus (FILETIME, comme le service), ou null s'il n'est plus lisible
        public static long? CreationProcessus(int pid)
        {
            IntPtr h = OpenProcess(0x1000, false, pid);
            if (h == IntPtr.Zero) return null;
            try { long c, f, n, u; return GetProcessTimes(h, out c, out f, out n, out u) ? (long?)c : null; }
            finally { CloseHandle(h); }
        }

        // Lit l'identité du processus ici, avec les droits de l'administrateur, et remplace ce que portait la commande : ce qui
        // est montré est ce que le service vérifie. Processus disparu : exception, la commande n'est pas envoyée
        public static void PreparerIdentite(Commande c)
        {
            // Une heure de création fournie (page « Réponses en cours », tirée du registre) doit être celle du processus qui
            // porte ce PID aujourd'hui : sinon le PID a été réutilisé par un autre programme (relecture de #120, D1)
            long? attendue = c.Creation;
            c.Chemin = null; c.Creation = null;
            if (!ActionSurProcessus(c)) return;
            int pid;
            if (!int.TryParse(c.Cible, out pid)) throw new InvalidOperationException(L.En ? "Invalid process." : "Processus invalide.");
            IntPtr h = OpenProcess(0x1000, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
            if (h == IntPtr.Zero) throw new InvalidOperationException(L.En ? "This process no longer exists, or cannot be read." : "Ce processus n'existe plus, ou ne peut pas être lu.");
            try
            {
                long creation, fin, noyau, utilisateur;
                var tampon = new StringBuilder(32768);
                int taille = tampon.Capacity;
                if (!GetProcessTimes(h, out creation, out fin, out noyau, out utilisateur) || !QueryFullProcessImageName(h, 0, tampon, ref taille))
                    throw new InvalidOperationException(L.En ? "The identity of this process cannot be read." : "L'identité de ce processus ne peut pas être lue.");
                // Le chemin est montré, pas comparé : un chemin très long est abrégé, l'arrêt du programme reste possible
                string chemin = tampon.ToString();
                c.Chemin = chemin.Length <= 1000 ? chemin : chemin.Substring(0, 500) + "…" + chemin.Substring(chemin.Length - 499);
                if (attendue.HasValue && attendue.Value != creation)
                    throw new InvalidOperationException(L.En ? "This process is no longer the one recorded: its PID now belongs to another program. Nothing is sent." : "Ce processus n'est plus celui enregistré : son PID désigne maintenant un autre programme. Rien n'est envoyé.");
                c.Creation = creation;
            }
            finally { CloseHandle(h); }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WintrustFichier { public int Taille; public string Chemin; public IntPtr Fichier; public IntPtr Sujet; }
        [StructLayout(LayoutKind.Sequential)]
        struct WintrustDonnees
        {
            public int Taille; public IntPtr Politique; public IntPtr Sip; public int Interface; public int Revocation; public int Choix;
            public IntPtr Fichier; public int Etat; public IntPtr Donnees; public IntPtr Url; public int Fournisseur; public int Contexte;
        }
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
        static extern int WinVerifyTrust(IntPtr fenetre, ref Guid action, ref WintrustDonnees donnees);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("wintrust.dll")]
        static extern IntPtr WTHelperProvDataFromStateData(IntPtr etat);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("wintrust.dll")]
        static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr donnees, int signataire, bool contreSignataire, int indexContre);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("wintrust.dll")]
        static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signataire, int certificat);

        // Sujet du signataire pris dans l'état de la vérification elle-même (WTD_STATEACTION_VERIFY), jamais en relisant le
        // fichier par son chemin : entre les deux lectures, un compte standard pouvait échanger le fichier (oplock) et faire
        // afficher un faux éditeur (audit de #113, S113-05 ; tri de l'inventaire de la phase 6, 2026-11-21)
        static string SujetDeLEtat(IntPtr etat)
        {
            IntPtr donnees = WTHelperProvDataFromStateData(etat);
            if (donnees == IntPtr.Zero) return null;
            IntPtr signataire = WTHelperGetProvSignerFromChain(donnees, 0, false, 0);
            if (signataire == IntPtr.Zero) return null;
            IntPtr cert = WTHelperGetProvCertFromChain(signataire, 0);
            if (cert == IntPtr.Zero) return null;
            // CRYPT_PROVIDER_CERT : cbStruct (DWORD, aligné), puis pCert (PCCERT_CONTEXT)
            IntPtr contexte = Marshal.ReadIntPtr(cert, IntPtr.Size);
            if (contexte == IntPtr.Zero) return null;
            return new System.Security.Cryptography.X509Certificates.X509Certificate(contexte).Subject;
        }

        // Pour un administrateur, le fichier d'un autre programme : jamais sur le réseau (le compte de l'administrateur s'y
        // authentifierait), et sur un autre fil, avec une échéance (verrou, fichier énorme). Le sujet n'est montré que si la
        // signature est valide : un certificat maison au nom d'un éditeur connu ne doit pas se lire comme tel (audit de #113)
        static string SignatureVerifiee(string chemin)
        {
            bool en = L.En;
            string nonLue = en ? "not checked" : "non vérifiée";
            bool local = chemin.Length > 3 && chemin[1] == ':' && chemin[2] == '\\' && chemin.IndexOf('…') < 0;
            if (local)
                try { local = new DriveInfo(chemin.Substring(0, 2)).DriveType == DriveType.Fixed; } catch { local = false; }
            if (!local) return nonLue + (en ? " (network, removable or shortened path)" : " (chemin réseau, amovible ou abrégé)");
            var lecture = System.Threading.Tasks.Task.Run(() =>
            {
                var fichier = new WintrustFichier { Taille = Marshal.SizeOf(typeof(WintrustFichier)), Chemin = chemin };
                IntPtr p = Marshal.AllocHGlobal(fichier.Taille);
                try
                {
                    Marshal.StructureToPtr(fichier, p, false);
                    // Etat = 1 (WTD_STATEACTION_VERIFY) : l'état de la vérification est gardé pour y lire le signataire,
                    // puis fermé (Etat = 2, WTD_STATEACTION_CLOSE) dans tous les cas
                    var donnees = new WintrustDonnees { Taille = Marshal.SizeOf(typeof(WintrustDonnees)), Interface = 2, Revocation = 0, Choix = 1, Fichier = p, Etat = 1 };
                    var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
                    try
                    {
                        if (WinVerifyTrust(new IntPtr(-1), ref action, ref donnees) != 0) return en ? "no valid embedded signature" : "aucune signature intégrée valide";
                        string sujet = SujetDeLEtat(donnees.Donnees);
                        if (string.IsNullOrEmpty(sujet)) return nonLue;
                        return sujet.Length <= 200 ? sujet : sujet.Substring(0, 200) + "…";
                    }
                    finally
                    {
                        donnees.Etat = 2;
                        WinVerifyTrust(new IntPtr(-1), ref action, ref donnees);
                    }
                }
                finally { Marshal.DestroyStructure(p, typeof(WintrustFichier)); Marshal.FreeHGlobal(p); }
            });
            try { return lecture.Wait(2000) ? Visible(lecture.Result) : nonLue + (en ? " (timed out)" : " (délai dépassé)"); }
            catch { return nonLue; }
        }

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr CreateFileW(string nom, uint acces, uint partage, IntPtr securite, uint creation, uint drapeaux, IntPtr modele);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern int GetFinalPathNameByHandleW(IntPtr h, StringBuilder chemin, int taille, int drapeaux);

        // Chemin réel du programme à isoler, celui que le service isolera (relecture de #118, S118-02). Seulement sur un
        // disque local fixe, dossiers parents lus sans être suivis, élément ouvert sans suivre de lien
        // (FILE_FLAG_OPEN_REPARSE_POINT), en lecture d'attributs seulement : pas de connexion réseau voulue au nom de
        // l'administrateur ; une course (dossier remplacé entre la lecture et l'ouverture) reste possible
        static string CheminReelTexte(string chemin)
        {
            bool en = L.En;
            bool fixe = chemin != null && chemin.Length >= 4 && chemin[1] == ':' && chemin[2] == '\\' && !chemin.StartsWith("\\\\");
            if (fixe)
                try { fixe = new DriveInfo(chemin.Substring(0, 2)).DriveType == DriveType.Fixed; } catch { fixe = false; }
            if (!fixe) return en ? "\nReal path: not read (not a path on a fixed local disk)" : "\nChemin réel : non lu (pas un chemin sur un disque local fixe)";
            // Sur un autre fil, avec une échéance : un dossier qui ne répond pas ne fige pas la confirmation (audit de #120)
            var lecture = System.Threading.Tasks.Task.Run(() => LireCheminReel(chemin, en));
            try { return lecture.Wait(2000) ? lecture.Result : (en ? "\nReal path: not read (timed out)" : "\nChemin réel : non lu (délai dépassé)"); }
            catch { return en ? "\nReal path: not read" : "\nChemin réel : non lu"; }
        }

        // Dossiers du chemin lus de la racine vers le fichier, sans être suivis (attributs de l'élément lui-même) : un
        // dossier qui est un point d'analyse n'est pas traversé avec le jeton de l'administrateur, qui s'authentifierait
        // auprès d'un partage (audit de #120, S120-01)
        public static bool ParentPointAnalyse(string chemin)
        {
            var parents = new List<string>();
            for (var d = Path.GetDirectoryName(chemin); !string.IsNullOrEmpty(d) && Path.GetDirectoryName(d) != null; d = Path.GetDirectoryName(d)) parents.Add(d);
            parents.Reverse();
            foreach (var p in parents)
            {
                var a = File.GetAttributes(p);
                if ((a & FileAttributes.ReparsePoint) != 0) return true;
            }
            return false;
        }

        static string LireCheminReel(string chemin, bool en)
        {
            try { if (ParentPointAnalyse(chemin)) return en ? "\nReal path: not read (a folder of the path is a link; the service refuses it)" : "\nChemin réel : non lu (un dossier du chemin est un lien ; le service le refuse)"; }
            catch { return en ? "\nReal path: not read (missing or unreadable)" : "\nChemin réel : non lu (absent ou illisible)"; }
            IntPtr h = CreateFileW(chemin, 0x80, 7, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
            if (h == new IntPtr(-1)) return en ? "\nReal path: not read (missing or unreadable)" : "\nChemin réel : non lu (absent ou illisible)";
            try
            {
                var tampon = new StringBuilder(32768);
                int n = GetFinalPathNameByHandleW(h, tampon, tampon.Capacity, 0);
                if (n <= 0 || n >= tampon.Capacity) return en ? "\nReal path: not read" : "\nChemin réel : non lu";
                string reel = tampon.ToString();
                if (reel.StartsWith("\\\\?\\") && !reel.StartsWith("\\\\?\\UNC\\")) reel = reel.Substring(4);
                bool different = !string.Equals(reel, chemin, StringComparison.OrdinalIgnoreCase);
                return (en ? "\nReal path: " : "\nChemin réel : ") + Visible(reel)
                    + (different ? (en ? "\n⚠ It differs from the path shown above: the service checks and isolates the real one, or refuses a path that goes through a link."
                                       : "\n⚠ Il diffère du chemin affiché : le service vérifie et isole le chemin réel, ou refuse un chemin qui passe par un lien.") : "");
            }
            finally { CloseHandle(h); }
        }

        // Nom, chemin, signature, heure de création, sur des lignes à part
        static string IdentiteTexte(Commande c)
        {
            bool en = L.En;
            if (string.IsNullOrEmpty(c.Chemin)) return en ? "\n(identity not read)" : "\n(identité non lue)";
            string signature = SignatureVerifiee(c.Chemin);
            string heure;
            try { heure = DateTime.FromFileTime(c.Creation ?? 0).ToString("yyyy-MM-dd HH:mm:ss"); } catch { heure = "?"; }
            // Pas de Path.GetFileName : il lève une exception sur un caractère interdit, et la commande vient d'un fichier
            return "\n" + Visible(c.Chemin.Substring(c.Chemin.LastIndexOf('\\') + 1)) + "\n" + Visible(c.Chemin)
                // La signature lue est celle du fichier à ce chemin : un dossier renommé après le lancement peut en montrer un
                // autre (audit de #113, S113-09)
                + "\n" + (en ? "Signature of the file at this path (not necessarily the process's): " : "Signature du fichier à ce chemin (pas forcément celle du processus) : ") + signature
                + "\n" + (en ? "Started: " : "Lancé le : ") + heure;
        }

        // Ce que la commande va faire, en clair : l'instance administrateur l'affiche avant d'envoyer, pour qu'un
        // autre programme ne puisse pas faire accepter « Tout débloquer » derrière l'invite UAC habituelle
        public static string Decrire(Commande c)
        {
            string v = c.Valeur ?? "", cible = c.Cible ?? "";
            // Textes venus de la commande, tels qu'affichés : passés par Visible (phase 1, suite de S58-02) ; « cible »
            // brute ne sert qu'aux recherches (quarantaine.json, alertes.json)
            string vc = Visible(cible), ip = Visible(c.Ip), nomDns = Visible(c.NomDns);
            bool en = L.En;
            switch (c.Action)
            {
                case "bloquer": return (en ? "Block " : "Bloquer ") + (string.IsNullOrEmpty(c.NomDns) ? ip : nomDns);
                case "bloquerIp": return (en ? "Block the address " : "Bloquer l'adresse ") + ip + (en ? " at the firewall" : " au pare-feu");
                // L'effet de 7 jours est dit avant d'agir (audit de #110, S110-08)
                case "debloquer": return (en ? "REMOVE the block on " : "RETIRER le blocage de ") + vc
                    + (en ? "\nIf it was set automatically, it will not be set again automatically for 7 days." : "\nS'il a été posé automatiquement, il ne sera pas reposé automatiquement pendant 7 jours.");
                case "toutDebloquer": return (en ? "REMOVE ALL blocks (hosts file and firewall)" : "RETIRER TOUS les blocages (fichier hosts et pare-feu)")
                    + (en ? "\nThose set automatically will not be set again automatically for 7 days." : "\nCeux posés automatiquement ne seront pas reposés automatiquement pendant 7 jours.");
                case "config": return (v == "true" ? (en ? "TURN ON: " : "ACTIVER : ") : (en ? "TURN OFF: " : "DÉSACTIVER : ")) + NomReglage(cible);
                case "majMenaces": return en ? "Update the threat lists" : "Mettre à jour les listes de menaces";
                case "tuer": return (en ? "Kill process " : "Tuer le processus ") + vc + IdentiteTexte(c);
                case "tuerChaine": return (en ? "Kill process " : "Tuer le processus ") + vc + (en ? " and all its descendants" : " et toute sa descendance") + IdentiteTexte(c);
                case "suspendre": return (en ? "Suspend process " : "Suspendre le processus ") + vc + IdentiteTexte(c);
                case "reprendre": return (en ? "RESUME process " : "REPRENDRE le processus ") + vc + IdentiteTexte(c)
                    + (en ? "\nIf it was suspended automatically, this program will not be suspended automatically for 7 days (except an interpreter recognised by its name, or a Windows program)."
                          : "\nS'il a été suspendu automatiquement, ce programme ne sera plus suspendu automatiquement pendant 7 jours (sauf interpréteur reconnu par son nom, ou programme de Windows).");
                case "quarantaine": return (en ? "Quarantine " : "Mettre en quarantaine ") + vc;
                case "incident":
                    return DecrireIncident(c, (Commun.Lire<List<IncidentSuivi>>("suivi-incidents.json") ?? new List<IncidentSuivi>()).FirstOrDefault(x => x.Id == cible));
                case "restaurer":
                    {
                        var q = (Commun.Lire<List<ElementQuarantaine>>("quarantaine.json") ?? new List<ElementQuarantaine>()).FirstOrDefault(x => x.Id == cible);
                        return (en ? "RESTORE from quarantine and make executable again: " : "SORTIR de la quarantaine et rendre de nouveau exécutable : ")
                            + (q == null ? (en ? "unknown item " : "élément inconnu ") + vc : Visible(q.CheminOrigine) + (en ? "\n(quarantined because: " : "\n(mis en quarantaine pour : ") + Visible(q.Raison) + ")");
                    }
                case "restaurerRepli":
                    {
                        var q = (Commun.Lire<List<ElementQuarantaine>>("quarantaine.json") ?? new List<ElementQuarantaine>()).FirstOrDefault(x => x.Id == cible);
                        return (en ? "RESTORE from quarantine into the deR4Tizer folder (ProgramData\\deR4Tizer\\restaurations): " : "SORTIR de la quarantaine dans le dossier de deR4Tizer (ProgramData\\deR4Tizer\\restaurations) : ")
                            + (q == null ? (en ? "unknown item " : "élément inconnu ") + vc : Visible(q.CheminOrigine));
                    }
                case "isolerProgramme": return (en ? "Isolate from the network: " : "Isoler du réseau : ") + vc + CheminReelTexte(cible);
                case "panique": return VueReponses.ConfirmationPanique(v != "off");
                case "baseline":
                    if (v == "defautsAppliquer") return (en ? "Set these audit sub-categories back to the Windows defaults: " : "Remettre aux valeurs par défaut de Windows ces sous-catégories d'audit : ") + vc
                        + (en ? "\nThe service sets them only if this is still the list of sub-categories read at 0." : "\nLe service ne les pose que si c'est encore la liste des sous-catégories lues à 0.");
                    if (v == "defautsApercu") return en ? "Read the audit sub-categories to set back to the Windows defaults (nothing is set)" : "Lire les sous-catégories d'audit à remettre aux valeurs par défaut de Windows (rien n'est posé)";
                    return (v == "annuler" ? (en ? "REVERT security settings: " : "ANNULER des réglages de sécurité : ") : v == "appliquer" ? (en ? "Apply security settings: " : "Appliquer des réglages de sécurité : ") : (en ? "Re-evaluate the baseline " : "Réévaluer la baseline ")) + vc;
                case "reglages":
                    {
                        var r = Commun.Json().Deserialize<Config>(v) ?? new Config();
                        // Tout ce qui est appliqué est affiché, port de l'API et protocole syslog compris (audit AUD6-04)
                        string api = r.Api != null && r.Api.Actif ? "port " + r.Api.Port + ", " + (r.Api.Reseau ? (en ? "network, allowed " : "réseau, autorisé ") + Lignes(r.Api.Adresses) : (en ? "this computer only" : "cet ordinateur seulement")) : (en ? "off" : "désactivée");
                        // Syslog désactivé : sa destination reste en configuration (et sert au message de test), elle est donc
                        // affichée aussi (audit de sécurité S58-03) ; texte affiché sans caractère de contrôle ni de mise en
                        // forme (S58-02 : un texte long ou inversé pouvait cacher le vrai contenu)
                        string dest = r.Syslog == null ? "" : Visible(r.Syslog.Hote + ":" + r.Syslog.Port + " (" + r.Syslog.Protocole + ", " + r.Syslog.Format + ", minimum " + r.Syslog.NiveauMin + ")");
                        string sys = r.Syslog != null && r.Syslog.Actif ? dest : (en ? "off" : "désactivé") + (r.Syslog != null && !string.IsNullOrEmpty(r.Syslog.Hote) ? " (" + dest + ")" : "");
                        // Langue de config.json renvoyée telle quelle : sans effet sur la langue affichée, réglée par utilisateur
                        // (constat T-17, prérelecture de #298, D2) ; toujours affichée, comme tout ce qui est appliqué (AUD6-04)
                        return (en ? "Change settings\n  • language kept in config.json (no effect on the displayed language): " : "Modifier les réglages\n  • langue gardée dans config.json (sans effet sur la langue affichée) : ") + Visible(r.Langue) + "\n  • syslog : " + sys + "\n  • API : " + api;
                    }
                case "testerSyslog":
                    {
                        var s = Commun.Json().Deserialize<ConfigSyslog>(v);
                        return Visible(s == null ? (en ? "Send a syslog test message to the configured server" : "Envoyer un message syslog de test au serveur configuré")
                            : (en ? "Send a syslog test message to " : "Envoyer un message syslog de test à ") + s.Hote + ":" + s.Port + " (" + s.Protocole + ")");
                    }
                case "jetonApi": return en ? "Show the export API token" : "Afficher le jeton de l'API d'export";
                case "nouveauJeton": return en ? "REPLACE the export API token" : "REMPLACER le jeton de l'API d'export";
                case "notifications":
                case "testerNotifications":
                    {
                        var d = Commun.Json().Deserialize<Dictionary<string, object>>(v) ?? new Dictionary<string, object>();
                        var canaux = new List<string>();
                        object o;
                        var conf = d.TryGetValue("Config", out o) ? o as Dictionary<string, object> : null;
                        Func<string, bool> actif = k => conf != null && conf.ContainsKey(k) && conf[k] is bool && (bool)conf[k];
                        // Adresse entière, puis la fin de son hôte à part (S60-06/07 : un hôte d'un seul tenant pouvait cacher sa fin)
                        Func<string, string> secret = k => d.TryGetValue(k, out o) && o is string && ((string)o).Length > 0 ? (((string)o) == "-" ? (en ? " (cleared)" : " (effacée)") : " → " + Visible(Hote((string)o)) + FinHoteLigne((string)o, en)) : "";
                        if (actif("Ntfy")) canaux.Add("ntfy" + secret("NtfyUrl"));
                        if (actif("Teams")) canaux.Add("Teams" + secret("TeamsUrl"));
                        // Canal désactivé dont l'adresse change quand même, et jeton ntfy : affichés aussi
                        if (!actif("Ntfy") && secret("NtfyUrl").Length > 0) canaux.Add((en ? "ntfy (off)" : "ntfy (désactivé)") + secret("NtfyUrl"));
                        if (!actif("Teams") && secret("TeamsUrl").Length > 0) canaux.Add((en ? "Teams (off)" : "Teams (désactivé)") + secret("TeamsUrl"));
                        if (d.TryGetValue("NtfyJeton", out o) && o is string && ((string)o).Length > 0)
                            canaux.Add((en ? "ntfy token " : "jeton ntfy ") + (((string)o) == "-" ? (en ? "cleared" : "effacé") : (en ? "new" : "nouveau")));
                        // Tout ce qui sera appliqué est affiché (audit, AUD6-02) : serveur, port, sécurité, compte, expéditeur
                        // et mot de passe (nouveau, effacé ou inchangé) ; un serveur, un port, un compte ou une sécurité changés sans nouveau mot de passe effacent
                        // l'ancien côté service, jamais envoyé à un autre serveur
                        Func<string, string> champ = k => conf != null && conf.ContainsKey(k) && conf[k] != null ? Visible(conf[k].ToString()) : "";
                        // Mot de passe de la commande (jamais sa valeur), rogné comme le rogne le service (notifications.rs,
                        // enregistrer_secrets et le compte changé : prérelecture de #307, S307-02) : « nouveau », « effacé » pour
                        // « - », sinon inchangé, effacé par le service si le serveur, le port, le compte ou la sécurité change
                        string mdpBrut = d.TryGetValue("SmtpMotDePasse", out o) ? (o as string ?? "").Trim() : "";
                        string mdp = mdpBrut.Length == 0 ? (en ? "unchanged (cleared if the server, port, account or security changes)" : "inchangé (effacé si le serveur, le port, le compte ou la sécurité change)")
                            : mdpBrut == "-" ? (en ? "cleared" : "effacé") : (en ? "new" : "nouveau");
                        // Canal e-mail éteint : le mot de passe tapé part quand même avec la commande, et les champs du serveur
                        // aussi (un serveur changé efface le mot de passe gardé) : dit aussi (relecture de #305, A305-1 ; S307-02)
                        if (!actif("Smtp") && (conf != null || mdpBrut.Length > 0))
                            canaux.Add((en ? "e-mail (off): SMTP password " : "e-mail (désactivé) : mot de passe SMTP ") + mdp);
                        if (actif("Smtp"))
                        {
                            canaux.Add((en ? "e-mail via " : "e-mail par ") + champ("SmtpServeur") + ":" + champ("SmtpPort")
                                + " (" + champ("SmtpSecurite") + (en ? ", account " : ", compte ") + champ("SmtpUtilisateur") + (en ? ", sender " : ", expéditeur ") + champ("Expediteur")
                                + (en ? ", password " : ", mot de passe ") + mdp + ")" + (en ? ", recipients " : ", destinataires ")
                                + Lignes(conf != null && conf.ContainsKey("Destinataires") && conf["Destinataires"] != null ? conf["Destinataires"].ToString() : ""));
                        }
                        if (conf != null) canaux.Add((en ? "minimum level " : "niveau minimal ") + champ("NiveauMin") + (en ? ", at most " : ", au plus ") + champ("MaxParHeure") + (en ? " per hour" : " par heure"));
                        // Chaque texte de la commande passe par Visible ; un canal par ligne, destinataires un par ligne (S58-05,
                        // S60-01) ; jamais tronqué (l'appelant refuse une confirmation trop longue)
                        return (c.Action == "testerNotifications" ? (en ? "Send a test notification" : "Envoyer une notification de test") : (en ? "Change alert forwarding" : "Modifier la remontée des alertes"))
                            + (canaux.Count == 0 ? (en ? " — all channels off" : " — tous les canaux désactivés") : string.Concat(canaux.Select(x => "\n  • " + x)));
                    }
                case "exception":
                    {
                        var a = (Commun.Lire<List<Alerte>>("alertes.json") ?? new List<Alerte>()).FirstOrDefault(x => x.Id == cible);
                        return (en ? "No longer alert for this behaviour (information only): " : "Ne plus alerter pour ce comportement (information seulement) : ")
                            + (a == null ? vc : Visible(a.Processus) + " — " + Visible(a.Destination) + " — " + Visible((a.Raisons ?? "").Substring(0, Math.Min(120, (a.Raisons ?? "").Length))));
                    }
                case "apprentissage":
                    return v == "terminer" ? (en ? "End learning mode now" : "Terminer le mode apprentissage maintenant")
                        : v == "recommencer" ? (en ? "Restart learning mode for 7 days (forget learned behaviours)\nFor 7 days, every non-critical alert without a strong signal is recorded as information and learned, including a malicious program active at that time: only on a computer known to be clean."
                                                     : "Relancer le mode apprentissage pour 7 jours (oublier les comportements appris)\nPendant 7 jours, toute alerte non critique sans signal fort est notée en information et mémorisée, y compris celle d'un programme malveillant actif à ce moment : seulement sur un poste que l'on sait sain.")
                        // Texte exact par valeur, fidèle à apprentissage::commande (relecture de #304) : « oublier-perimees » ne
                        // supprime que les exceptions d'une version précédente ; une valeur inconnue est dite inconnue, jamais
                        // présentée par un texte rassurant. « oublier » : pendant un apprentissage en cours, un comportement sans
                        // exception est noté en information et mémorisé, pas forcément en alerte (prérelecture de #307, S307-03)
                        : v == "oublier" ? (en ? "DELETE all alert exceptions, current ones and those from a previous version\nThe behaviours concerned will no longer be covered by an exception: an alert, or information that is learned while learning mode is on."
                                               : "SUPPRIMER toutes les exceptions d'alerte, actuelles et d'une version précédente\nLes comportements concernés ne seront plus couverts par une exception : alerte, ou information mémorisée tant que le mode apprentissage est en cours.")
                        : v == "oublier-perimees" ? (en ? "DELETE only the alert exceptions from a previous version (they no longer apply)\nCurrent exceptions are kept."
                                                        : "SUPPRIMER seulement les exceptions d'alerte d'une version précédente (elles ne s'appliquent plus)\nLes exceptions actuelles sont gardées.")
                        : (en ? "Unknown learning-mode command: " : "Commande d'apprentissage inconnue : ") + Visible(v)
                            + (en ? "\nThis interface does not know what it would do: cancel." : "\nCette interface ne sait pas ce qu'elle ferait : annulez.");
                case "majVerifier": return en ? "Check for an update now (and install it if it is verified)" : "Rechercher une mise à jour maintenant (et l'installer si elle est vérifiée)";
                case "majConfig":
                    {
                        var m = Commun.Json().Deserialize<ConfigMaj>(v) ?? new ConfigMaj();
                        // Adresse vide : le service applique l'adresse par défaut (S68b-02) ; une autre adresse est signalée
                        string defaut = new ConfigMaj().Url, url = string.IsNullOrEmpty(m.Url) ? defaut : m.Url;
                        return (en ? "Update settings\n  • automatic installation: " : "Réglages de mise à jour\n  • installation automatique : ") + (m.Auto ? (en ? "yes" : "oui") : (en ? "no" : "non"))
                            + (en ? "\n  • manifest: " : "\n  • manifeste : ") + (url == defaut ? (en ? "default address " : "adresse par défaut ") : (en ? "MODIFIED ADDRESS " : "ADRESSE MODIFIÉE ")) + Visible(url) + FinHoteLigne(url, en);
                    }
                case "autoriserLecteur":
                    {
                        string nom = v;
                        try { nom = new SecurityIdentifier(v).Translate(typeof(NTAccount)).Value; } catch { }
                        return (en ? "Allow the account " : "Autoriser le compte ") + Visible(nom) + (en ? " to read deR4Tizer data (events, sessions, alerts)" : " à lire les données de deR4Tizer (événements, sessions, alertes)");
                    }
                // Filtrage par nom de domaine (PR 7.5b) : ce qui change est dit avant d'agir (dossier, § 4.5)
                case "filtrage":
                    return v == "on"
                        ? (en ? "TURN ON domain-name filtering\n  • Wi-Fi and Ethernet cards will use the deR4Tizer resolver (127.0.0.1, ::1)\n  • your current DNS servers stay as fallback\n  • turned off, the cards return to their original settings (recorded before any change)"
                              : "ACTIVER le filtrage par nom de domaine\n  • les cartes Wi-Fi et Ethernet utiliseront le résolveur de deR4Tizer (127.0.0.1, ::1)\n  • vos serveurs DNS actuels restent en secours\n  • à la désactivation, les cartes reviennent à leur réglage d'origine (noté avant toute modification)")
                          + "\n  • " + TextesFiltrage.AmontALActivation(Commun.Lire<EtatFiltrage>("filtrage-etat.json"))
                        : (en ? "TURN OFF domain-name filtering: cards returned to their original DNS settings" : "DÉSACTIVER le filtrage par nom de domaine : cartes rendues à leur réglage DNS d'origine");
                case "filtrageCategories":
                    {
                        var noms = v.Split(',').Select(x => x.Trim()).Where(x => x.Length > 0).Select(x => x == "securite" ? (en ? "safe browsing" : "navigation sécurisée") : x == "publicite" ? (en ? "ads and tracking" : "publicités et pistage") : Visible(x)).ToList();
                        // Navigation sécurisée sans liste de sécurité publiée : rien n'est bloqué, dit avant d'agir (relecture de #166)
                        bool securite = v.Split(',').Select(x => x.Trim()).Contains("securite");
                        var etatF = Commun.Lire<EtatFiltrage>("filtrage-etat.json");
                        string avert = securite && TextesFiltrage.SansListeSecurite(etatF)
                            ? "\n  • " + (en ? "safe browsing: " : "navigation sécurisée : ") + TextesFiltrage.RienBloqueSecurite(etatF) : "";
                        return (en ? "Filtering categories: " : "Catégories du filtrage : ") + (noms.Count == 0 ? (en ? "none (nothing is blocked)" : "aucune (rien n'est bloqué)") : string.Join(", ", noms)) + avert;
                    }
                // Résolveur d'amont (PR 7.6) : le tiers est nommé et l'envoi de ses requêtes est dit avant d'agir (dossier, § 4.6)
                case "filtrageAmont":
                    return TextesFiltrage.NomTiers(v) != null
                        ? (en ? "Use " : "Utiliser ") + TextesFiltrage.NomTiers(v) + (en ? " as upstream resolver\n  • " : " comme résolveur d'amont\n  • ") + TextesFiltrage.PresentationTiers(v)
                            + (en ? "\n  • your DNS queries that are not blocked will be SENT TO " : "\n  • vos requêtes DNS non bloquées seront ENVOYÉES À ") + TextesFiltrage.NomTiers(v)
                            + (en ? "\n  • local names and reverse lookups of private addresses the computer does not resolve itself are sent too: on a company network, keep your network's resolver"
                                  : "\n  • les noms locaux et les requêtes inverses d'adresses privées que le poste ne résout pas lui-même lui sont aussi envoyés : sur un réseau d'entreprise, gardez le résolveur de votre réseau")
                            + (en ? "\n  • if it does not answer (captive portal), your network's DNS takes over, after up to 30 s then up to 5 minutes WITHOUT filtering\n  • reversible at any time"
                                  : "\n  • s'il ne répond pas (portail captif), le DNS de votre réseau prend le relais, après jusqu'à 30 s puis jusqu'à 5 minutes SANS filtrage\n  • réversible à tout moment")
                        : (en ? "Go back to your network's resolver" : "Revenir au résolveur de votre réseau");
                case "filtrageAutoriser": return (en ? "Never block " : "Ne jamais bloquer ") + nomDns + (en ? " and its subdomains (filtering)" : " ni ses sous-domaines (filtrage)");
                case "filtrageRetirer": return (en ? "Remove " : "Retirer ") + nomDns + (en ? " from the allowed domains (filtering)" : " des domaines autorisés (filtrage)");
                default: return Visible(c.Action) + " " + vc;
            }
        }

        // Ce que la transition va faire. L'état visé est toujours montré, même si le suivi n'est pas lisible : le service reste seul juge (audit de #105, S105-05)
        public static string DecrireIncident(Commande c, IncidentSuivi i)
        {
            bool en = L.En;
            string motif = c.Type == "Resolu" ? (en ? "resolved" : "résolu") : c.Type == "FauxPositif" ? (en ? "false positive" : "faux positif") : c.Type == "Accepte" ? (en ? "risk accepted" : "risque accepté") : Visible(c.Type);
            string vers = VueIncidents.EtatEnTexte(c.Valeur);
            return (en ? "Change the state of incident " : "Changer l'état de l'incident ") + Visible(c.Cible)
                + (i == null
                    ? (en ? " (unknown or unreadable)\n  • new state: " : " (inconnu, ou suivi illisible)\n  • nouvel état : ") + vers
                    : "\n  • " + Visible(i.Entite)
                        + "\n  • " + Visible(i.Niveau) + " ; " + string.Join(", ", (i.Regles ?? new List<string>()).Select(Visible)) + " ; " + i.NombreAlertes + (en ? " alert(s)" : " alerte(s)")
                        + "\n  • " + VueIncidents.EtatEnTexte(i.Etat) + " → " + vers)
                + (string.IsNullOrEmpty(c.Type) ? "" : (en ? "\n  • reason: " : "\n  • motif : ") + motif)
                + (string.IsNullOrEmpty(c.Raison) ? "" : (en ? "\n  • note: " : "\n  • note : ") + Visible(c.Raison));
        }

        // Texte de confirmation sans caractère de contrôle (retours à la ligne compris) ni de mise en forme invisible (sens
        // d'écriture, largeur nulle) : remplacés par « ? », pour que rien ne repousse ni n'inverse le reste (S58-02)
        internal static string Visible(string s)
        {
            if (s == null) return "";
            // Espaces de toute sorte (insécables, idéographiques…) ramenés à une seule espace simple (S58-05, S58-06 ; le
            // service les refuse aussi). Jamais de troncature : une confirmation trop longue est refusée par l'appelant.
            // À appliquer à chaque texte venu de la commande ; les retours à la ligne de la mise en page sont ajoutés après
            var b = new System.Text.StringBuilder(s.Length);
            bool espace = false;
            // Par point de code, pas par unité UTF-16 : les étiquettes (U+E0001, U+E0020-E007F), les sélecteurs de variante
            // U+E0100-E01EF et les combinants des plans supplémentaires passaient en deux moitiés (audit du 2026-11-23,
            // A-1-5). Une moitié isolée vaut « ? », un point de code non attribué ou privé aussi
            for (int i = 0; i < s.Length; i++)
            {
                char ch = s[i];
                if (char.IsSurrogate(ch))
                {
                    espace = false;
                    if (char.IsHighSurrogate(ch) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
                    {
                        var catP = System.Globalization.CharUnicodeInfo.GetUnicodeCategory(s, i);
                        if (catP == System.Globalization.UnicodeCategory.Format || catP == System.Globalization.UnicodeCategory.NonSpacingMark
                            || catP == System.Globalization.UnicodeCategory.EnclosingMark || catP == System.Globalization.UnicodeCategory.SpacingCombiningMark
                            || catP == System.Globalization.UnicodeCategory.OtherNotAssigned || catP == System.Globalization.UnicodeCategory.PrivateUse)
                            b.Append('?');
                        else b.Append(ch).Append(s[i + 1]);
                        i++;
                    }
                    else b.Append('?');
                    continue;
                }
                if (char.IsWhiteSpace(ch) && ch != '\n') { if (!espace) b.Append(' '); espace = true; continue; }
                espace = false;
                // Signes combinants (Mn, Me) aussi : empilés, ils débordaient sur les lignes voisines (audit de #69, S69-04)
                var cat = char.GetUnicodeCategory(ch);
                b.Append(char.IsControl(ch) || cat == System.Globalization.UnicodeCategory.Format || cat == System.Globalization.UnicodeCategory.NonSpacingMark
                    || cat == System.Globalization.UnicodeCategory.EnclosingMark ? '?' : ch);
            }
            return b.ToString();
        }

        // Valeur copiée vers le presse-papiers (« Copier » des pages d'aujourd'hui ; audit de #139, S139-01) : la valeur
        // exacte reste lisible (pas de « ? »), mais aucun caractère de contrôle, de mise en forme ni séparateur de ligne
        // ne passe tel quel : un retour à la ligne collé dans une console exécuterait la suite. Écrits \r, \n, \t, \uXXXX
        internal static string Echappe(string s)
        {
            if (s == null) return "";
            var b = new System.Text.StringBuilder(s.Length);
            foreach (char ch in s)
            {
                var cat = char.GetUnicodeCategory(ch);
                if (ch == '\r') b.Append("\\r");
                else if (ch == '\n') b.Append("\\n");
                else if (ch == '\t') b.Append("\\t");
                else if (char.IsControl(ch) || cat == System.Globalization.UnicodeCategory.Format || cat == System.Globalization.UnicodeCategory.LineSeparator
                    || cat == System.Globalization.UnicodeCategory.ParagraphSeparator)
                    b.Append("\\u").Append(((int)ch).ToString("X4", System.Globalization.CultureInfo.InvariantCulture));
                else b.Append(ch);
            }
            return b.ToString();
        }

        // Liste (destinataires, adresses autorisées) : un élément par ligne, avec leur nombre, découpée comme le service
        // la découpe (« , », « ; », espace) : rien ne se cache au bout d'une ligne trop large (S60-01, S60-03)
        static string Lignes(string brut)
        {
            var l = (brut ?? "").Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            return "(" + l.Length + ")" + string.Concat(l.Select(x => "\n      • " + Visible(x)));
        }

        // Adresse web entière, en ASCII (IdnHost : un hôte en homoglyphes reste visible) : l'hôte seul ne suffisait pas
        // (audit de sécurité de #52, C1) : « https://ntfy.sh/sujet-d-un-attaquant » s'affichait « ntfy.sh », comme le
        // réglage légitime, et les alertes partaient chez l'attaquant. La confirmation est vue par l'administrateur seul.
        static string Hote(string url)
        {
            Uri u;
            return Uri.TryCreate(url, UriKind.Absolute, out u) ? u.Scheme + "://" + u.IdnHost + (u.IsDefaultPort ? "" : ":" + u.Port) + u.PathAndQuery : "?";
        }

        // Fin de l'hôte d'une adresse, sur sa propre ligne : adresse IP entière, sinon ses deux derniers niveaux (approximation
        // du domaine enregistrable, sans liste des suffixes publics : « exemple.co.uk » donne « co.uk »)
        static string FinHoteLigne(string url, bool en)
        {
            Uri u;
            if (!Uri.TryCreate(url, UriKind.Absolute, out u)) return "";
            string h = u.IdnHost.TrimEnd('.');
            if (u.HostNameType != UriHostNameType.Dns) return (en ? "\n      host: " : "\n      hôte : ") + Visible(h);
            var n = h.Split('.');
            return (en ? "\n      host ends with: " : "\n      l'hôte se termine par : ") + Visible(n.Length <= 2 ? h : n[n.Length - 2] + "." + n[n.Length - 1]);
        }

        // Commandes qui affaiblissent la protection : apprentissage relancé (comportements oubliés, alertes apprises 7 jours),
        // réglage coupé, tous les blocages levés, baseline annulée, filtrage coupé, sortie de quarantaine (audit du
        // 2026-11-23, A-1-2). Audit de #277 (S277-02) : aussi une exception d'alerte, un blocage levé, un processus repris
        // (non suspendu automatiquement 7 jours), le mode panique coupé, un domaine autorisé ou retiré, les catégories du
        // filtrage (l'assistant ne connaît pas les catégories actuelles), un compte autorisé à lire les données, et les
        // réglages : la commande porte toute la configuration syslog et API (destination des journaux, API ouverte sur le
        // réseau), dont l'assistant ne connaît pas l'état actuel. « apprentissage » « oublier » et « oublier-perimees »
        // n'affaiblissent pas (relecture de #304) : supprimer une exception rend son comportement signalé comme sans exception
        // (alerte, ou information mémorisée pendant un apprentissage en cours : autant ou plus, jamais moins), et celles
        // d'une version précédente ne s'appliquent déjà plus ; une valeur inconnue est refusée par le service (validation.rs)
        // et dite inconnue par Decrire. Décision pure, testée par tests\test-confirmations.ps1
        public static bool Affaiblit(Commande c)
        {
            if (c == null) return false;
            string v = c.Valeur ?? "";
            switch (c.Action)
            {
                case "apprentissage": return v == "recommencer";
                case "config": return v != "true";
                case "toutDebloquer": case "restaurer": case "restaurerRepli": return true;
                case "exception": case "debloquer": case "reprendre": case "autoriserLecteur": case "reglages": return true;
                case "filtrageAutoriser": case "filtrageRetirer": case "filtrageCategories": return true;
                case "baseline": return v == "annuler";
                case "filtrage": return v != "on";
                case "panique": return v == "off";
                default: return false;
            }
        }

        public static string AvertissementAffaiblit(bool en)
        {
            return en ? "⚠ This request may not come from you: if you did not ask for anything in deR4Tizer, cancel."
                      : "⚠ Cette demande ne vient peut-être pas de vous : si vous n'avez rien demandé dans deR4Tizer, annulez.";
        }

        // Titre court de la fenêtre de confirmation (constat T-16) : table fixe par action, choisi par les mêmes conditions que
        // Decrire, jamais un texte venu de la commande ; ce que fait la commande reste dit par Decrire, dans la zone de texte.
        // Action inconnue : titre fixe « Commande inconnue ». Décision pure, testée par tests\test-confirmations.ps1
        public static string TitreConfirmation(Commande c, bool en)
        {
            if (c == null) return en ? "Unknown command" : "Commande inconnue";
            string v = c.Valeur ?? "";
            switch (c.Action)
            {
                case "bloquer": return string.IsNullOrEmpty(c.NomDns) ? (en ? "Block an address" : "Bloquer une adresse") : (en ? "Block a domain" : "Bloquer un domaine");
                case "bloquerIp": return en ? "Block an address at the firewall" : "Bloquer une adresse au pare-feu";
                case "debloquer": return en ? "Remove a block" : "Retirer un blocage";
                case "toutDebloquer": return en ? "Remove all blocks" : "Retirer tous les blocages";
                case "config": return v == "true" ? (en ? "Turn on a setting" : "Activer un réglage") : (en ? "Turn off a setting" : "Désactiver un réglage");
                case "majMenaces": return en ? "Update the threat lists" : "Mettre à jour les listes de menaces";
                case "tuer": return en ? "Kill a process" : "Tuer un processus";
                case "tuerChaine": return en ? "Kill a process and its descendants" : "Tuer un processus et sa descendance";
                case "suspendre": return en ? "Suspend a process" : "Suspendre un processus";
                case "reprendre": return en ? "Resume a process" : "Reprendre un processus";
                case "quarantaine": return en ? "Quarantine a file" : "Mettre un fichier en quarantaine";
                case "incident": return en ? "Change the state of an incident" : "Changer l'état d'un incident";
                case "restaurer": return en ? "Restore from quarantine" : "Sortir de la quarantaine";
                case "restaurerRepli": return en ? "Restore from quarantine (deR4Tizer folder)" : "Sortir de la quarantaine (dossier de deR4Tizer)";
                case "isolerProgramme": return en ? "Isolate a program from the network" : "Isoler un programme du réseau";
                case "panique": return v != "off" ? (en ? "Turn on panic mode" : "Activer le mode panique") : (en ? "Turn off panic mode" : "Désactiver le mode panique");
                case "baseline": return v == "annuler" ? (en ? "Revert security settings" : "Annuler des réglages de sécurité")
                    : v == "defautsAppliquer" ? (en ? "Set Windows default audit settings" : "Remettre les valeurs d'audit par défaut de Windows")
                    : v == "defautsApercu" ? (en ? "Read the Windows default audit settings" : "Lire les valeurs d'audit par défaut de Windows")
                    : v == "appliquer" ? (en ? "Apply security settings" : "Appliquer des réglages de sécurité") : (en ? "Re-evaluate the baseline" : "Réévaluer la baseline");
                case "reglages": return en ? "Change settings" : "Modifier les réglages";
                case "testerSyslog": return en ? "Send a syslog test message" : "Envoyer un message syslog de test";
                case "jetonApi": return en ? "Show the export API token" : "Afficher le jeton de l'API d'export";
                case "nouveauJeton": return en ? "Replace the export API token" : "Remplacer le jeton de l'API d'export";
                case "notifications": return en ? "Change alert forwarding" : "Modifier la remontée des alertes";
                case "testerNotifications": return en ? "Send a test notification" : "Envoyer une notification de test";
                case "exception": return en ? "Add an alert exception" : "Ajouter une exception d'alerte";
                case "apprentissage": return v == "terminer" ? (en ? "End learning mode" : "Terminer l'apprentissage")
                    : v == "recommencer" ? (en ? "Restart learning mode" : "Relancer l'apprentissage")
                    : v == "oublier" ? (en ? "Delete all alert exceptions" : "Supprimer toutes les exceptions d'alerte")
                    : v == "oublier-perimees" ? (en ? "Delete exceptions from a previous version" : "Supprimer les exceptions d'une version précédente")
                    : (en ? "Unknown learning-mode command" : "Commande d'apprentissage inconnue");
                case "majVerifier": return en ? "Check for an update" : "Rechercher une mise à jour";
                case "majConfig": return en ? "Change update settings" : "Modifier les réglages de mise à jour";
                case "autoriserLecteur": return en ? "Allow an account to read the data" : "Autoriser un compte à lire les données";
                case "filtrage": return v == "on" ? (en ? "Turn on domain filtering" : "Activer le filtrage des domaines") : (en ? "Turn off domain filtering" : "Désactiver le filtrage des domaines");
                case "filtrageCategories": return en ? "Change the filtering categories" : "Modifier les catégories du filtrage";
                case "filtrageAmont": return TextesFiltrage.NomTiers(v) != null ? (en ? "Change the upstream resolver" : "Changer de résolveur d'amont") : (en ? "Go back to your network's resolver" : "Revenir au résolveur de votre réseau");
                case "filtrageAutoriser": return en ? "Allow a domain (filtering)" : "Autoriser un domaine (filtrage)";
                case "filtrageRetirer": return en ? "Remove an allowed domain (filtering)" : "Retirer un domaine autorisé (filtrage)";
                default: return en ? "Unknown command" : "Commande inconnue";
            }
        }

        // Ligne de la zone de texte de la confirmation : niveau 0 (description), 1 (conséquence) ou 2 (détail, retrait de 6)
        public sealed class LigneConfirmation
        {
            public int Niveau;
            public bool Puce;
            public string Texte;
        }

        // Texte de Decrire mis en liste (constat T-16) : la première ligne est la description, chaque ligne suivante un
        // élément ; rien n'est retiré ni reformulé, seuls le retrait de tête et la puce « • » de tête deviennent une mise en
        // forme (« • » au niveau 1, « ◦ » au niveau 2 ; une ligne de niveau 2 sans puce, comme la fin de l'hôte, reste sans).
        // Chaque ligne passe encore par Visible (« Visible partout », A-1-5) : la mise en page ne fait réapparaître aucun
        // caractère invisible. Décision pure, testée par tests\test-confirmations.ps1
        public static List<LigneConfirmation> LignesConfirmation(string texte)
        {
            var r = new List<LigneConfirmation>();
            var lignes = (texte ?? "").Replace("\r\n", "\n").Split('\n');
            for (int i = 0; i < lignes.Length; i++)
            {
                if (i == 0) { r.Add(new LigneConfirmation { Niveau = 0, Texte = Visible(lignes[0]) }); continue; }
                string t = lignes[i].TrimStart(' ');
                int retrait = lignes[i].Length - t.Length;
                bool puce = t.StartsWith("• ");
                if (puce) t = t.Substring(2);
                int niveau = retrait >= 6 ? 2 : 1;
                r.Add(new LigneConfirmation { Niveau = niveau, Puce = t.Length > 0 && (puce || niveau == 1), Texte = Visible(t) });
            }
            return r;
        }

        // Texte brut de la zone : une ligne par élément, la puce suivie d'une tabulation (alignement des lignes renvoyées)
        public static string TexteZoneConfirmation(List<LigneConfirmation> lignes)
        {
            return string.Join("\n", lignes.Select(l => (l.Puce ? (l.Niveau == 2 ? "◦\t" : "•\t") : "") + l.Texte));
        }

        // Hauteur de la zone de texte (constat T-16) : tout le contenu tant que la fenêtre tient dans 70 % de la hauteur de
        // l'écran, sinon la place qui reste (défilement), jamais moins de 80 px. Décision pure, testée
        public static int HauteurZoneConfirmation(int contenu, int autour, int ecran)
        {
            return Math.Min(contenu, Math.Max(80, ecran * 7 / 10 - autour));
        }

        // Libellé de « Continuer » : secondes restantes avant l'armement, entre parenthèses (constat T-16)
        public static string TexteContinuer(bool en, int restant)
        {
            string t = en ? "Continue" : "Continuer";
            return restant > 0 ? t + " (" + restant + ")" : t;
        }

        // Bouton de la fenêtre de confirmation : un vrai Button (DialogResult, Entrée et Échap inchangés), dessiné au thème.
        // L'accent suit le bouton que l'Entrée active (IsDefault) : « Annuler » à l'ouverture (AcceptButton) ; si
        // l'utilisateur passe sur « Continuer » par Tab, WinForms en fait le bouton par défaut, comme avec les boutons
        // standard d'avant, et l'accent passe sur lui (prérelecture de #296). Repère de focus quand le clavier sert
        sealed class BoutonConfirmation : Button
        {
            public BoutonConfirmation()
            {
                FlatStyle = FlatStyle.Flat;
                UseMnemonic = false;
                SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
            }

            // Vrai pour le bouton que l'Entrée active
            public bool Accent { get { return IsDefault; } }

            protected override void OnPaint(PaintEventArgs e)
            {
                Dessiner(e.Graphics, ClientRectangle, Text, Font, Enabled, Accent, Focused && ShowFocusCues, Parent != null ? Parent.BackColor : Theme.Panneau);
            }

            // Dessin seul, testé : accent (bordure et fond bleutés) pour le bouton visé par l'Entrée, repère de focus en
            // pointillés à l'intérieur, texte grisé tant que le bouton est désarmé
            public static void Dessiner(Graphics g, Rectangle r, string texte, Font police, bool actif, bool accent, bool focus, Color fondParent)
            {
                g.Clear(fondParent);
                g.SmoothingMode = SmoothingMode.AntiAlias;
                using (var chemin = Theme.Arrondi(new RectangleF(r.X + 1f, r.Y + 1f, r.Width - 3f, r.Height - 3f), 6f))
                {
                    using (var fond = new SolidBrush(accent ? Theme.Melange(Theme.Panneau, Theme.Cyan, 0.14f) : Theme.Panneau)) g.FillPath(fond, chemin);
                    using (var trait = new Pen(accent ? Theme.Cyan : Theme.Bordure, accent ? 2f : 1f)) g.DrawPath(trait, chemin);
                }
                if (focus)
                {
                    g.SmoothingMode = SmoothingMode.None;
                    using (var p = new Pen(Theme.Texte, 1f) { DashStyle = DashStyle.Dot }) g.DrawRectangle(p, r.X + 5, r.Y + 5, r.Width - 11, r.Height - 11);
                }
                TextRenderer.DrawText(g, texte, police, r, actif ? Theme.Texte : Theme.Melange(Theme.TexteDim, Theme.Panneau, 0.4f),
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        struct FormatParagraphe
        {
            public int Taille;
            public uint Masque;
            public short Numerotation, Effets;
            public int RetraitDebut, RetraitDroit, Decalage;
            public short Alignement, NombreTabulations;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)] public int[] Tabulations;
            public int EspaceAvant, EspaceApres, Interligne;
            public short Style;
            public byte RegleInterligne, NiveauPlan;
            public short PoidsTrame, StyleTrame, DebutNumerotation, StyleNumerotation, TabulationNumerotation, EspaceBordure, LargeurBordure, Bordures;
        }

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("user32.dll", EntryPoint = "SendMessage")]
        static extern IntPtr EnvoyerFormat(IntPtr h, int message, IntPtr w, ref FormatParagraphe f);

        // Espace après les paragraphes de la sélection (EM_SETPARAFORMAT, PFM_SPACEAFTER), en twips ; présentation seule
        static void EspaceApres(RichTextBox zone, int twips)
        {
            var f = new FormatParagraphe { Taille = Marshal.SizeOf(typeof(FormatParagraphe)), Masque = 0x80, EspaceApres = twips, Tabulations = new int[32] };
            EnvoyerFormat(zone.Handle, 0x0447, IntPtr.Zero, ref f);
        }

        // Fenêtre de confirmation de l'assistant élevé (S60-06/07) : texte entier, renvoyé à la ligne même au milieu d'un mot
        // d'un seul tenant, avec défilement ; rien ne sort de l'écran. « Annuler » par défaut (Entrée, Échap, fermeture).
        // Commande qui affaiblit la protection (Affaiblit), dans l'assistant élevé : tout programme du compte peut le lancer,
        // la fenêtre le dit en tête et « Continuer » n'est armé qu'après 2 s (audit du 2026-11-23, A-1-2).
        // Présentation (constat T-16, maquettes validées par le mainteneur) : thème sombre et police de l'interface, barre de
        // titre sombre, icône du produit, titre court d'une table fixe (TitreConfirmation, jamais un texte de la commande),
        // texte de Decrire dans une zone sombre en lecture seule (sélection et copie possibles ; texte brut, jamais lu comme du
        // RTF), conséquences en liste, bandeau rouge pour une commande qui affaiblit, secondes restantes sur « Continuer » ;
        // largeur 600, hauteur ajustée au contenu jusqu'à 70 % de l'écran, défilement au-delà. Délais, « Annuler » par défaut
        // et texte affiché inchangés
        public static Form FenetreConfirmation(string titre, string texte, bool en, bool affaiblit = false)
        {
            const int largeur = 600, marge = 24, xTexte = 88, hautPied = 64;
            Font corps = Theme.PoliceInterface(10.5f, false), gras = Theme.PoliceInterface(10.5f, true), petit = Theme.PoliceInterface(9f, false),
                fTitre = Theme.PoliceInterface(14f, true);
            var f = new Form
            {
                Text = en ? "deR4Tizer (administrator)" : "deR4Tizer (administrateur)", Icon = Theme.IconeApplication(32), StartPosition = FormStartPosition.Manual,
                FormBorderStyle = FormBorderStyle.FixedSingle, MinimizeBox = false, MaximizeBox = false, ShowInTaskbar = true, TopMost = true,
                ClientSize = new Size(largeur, 400), Font = corps, BackColor = Theme.Panneau, ForeColor = Theme.Texte, AutoScaleMode = AutoScaleMode.None
            };
            // Barre de titre sombre ; sans effet (ancien Windows, DWM absent), la fenêtre reste utilisable telle quelle
            f.HandleCreated += (s, e) => Theme.BarreTitreSombre(f.Handle);
            Func<string, Font, int, int> hauteur = (t, police, l) => TextRenderer.MeasureText(t, police, new Size(l, int.MaxValue), TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl | TextFormatFlags.NoPrefix).Height;
            int y = 0;

            // Bandeau rouge d'une commande qui affaiblit (A-1-2) : la phrase d'AvertissementAffaiblit, son « ⚠ » dessiné à gauche
            if (affaiblit)
            {
                string phrase = Visible(AvertissementAffaiblit(en));
                if (phrase.StartsWith("⚠ ")) phrase = phrase.Substring(2);
                int lPhrase = largeur - 56 - marge, hPhrase = hauteur(phrase, gras, lPhrase);
                var bandeau = new Panel { Name = "Bandeau", BackColor = Theme.FondCritique, Bounds = new Rectangle(0, 0, largeur, hPhrase + 28) };
                bandeau.Controls.Add(new Label { Name = "Avertissement", Text = phrase, Font = gras, ForeColor = Theme.Texte, BackColor = Theme.FondCritique, UseMnemonic = false, Bounds = new Rectangle(56, 14, lPhrase, hPhrase) });
                bandeau.Paint += (s, e) =>
                {
                    var g = e.Graphics;
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    using (var b = new SolidBrush(Theme.Rouge)) g.FillRectangle(b, 0, 0, 4, bandeau.Height);
                    using (var p = new Pen(Theme.Rouge, 1.8f) { LineJoin = LineJoin.Round })
                    {
                        g.DrawPolygon(p, new[] { new PointF(31, 15), new PointF(42, 34), new PointF(20, 34) });
                        g.DrawLine(p, 31, 21.5f, 31, 27.5f);
                    }
                    using (var b = new SolidBrush(Theme.Rouge)) g.FillEllipse(b, 30f, 29.6f, 2.2f, 2.2f);
                };
                f.Controls.Add(bandeau);
                y += bandeau.Height;
            }

            // En-tête : icône du produit, titre court (table fixe), « deR4Tizer (administrateur) va : »
            string sous = en ? "deR4Tizer (administrator) is about to:" : "deR4Tizer (administrateur) va :", titreVu = Visible(titre);
            int lEntete = largeur - xTexte - marge, hTitre = hauteur(titreVu, fTitre, lEntete), hSous = hauteur(sous, petit, lEntete);
            f.Controls.Add(new PictureBox { Name = "Icone", Image = Theme.ImageApplication(48), SizeMode = PictureBoxSizeMode.Zoom, BackColor = Theme.Panneau, Bounds = new Rectangle(marge, y + 20, 48, 48) });
            f.Controls.Add(new Label { Name = "Titre", Text = titreVu, Font = fTitre, ForeColor = Theme.Texte, BackColor = Theme.Panneau, UseMnemonic = false, Bounds = new Rectangle(xTexte, y + 18, lEntete, hTitre) });
            f.Controls.Add(new Label { Name = "SousTitre", Text = sous, Font = petit, ForeColor = Theme.TexteDim, BackColor = Theme.Panneau, UseMnemonic = false, Bounds = new Rectangle(xTexte, y + 20 + hTitre, lEntete, hSous) });
            y += Math.Max(84, 20 + hTitre + hSous + 16);

            // Zone sombre en lecture seule : texte de Decrire, en liste. Texte brut (Text : SF_TEXT), jamais du RTF ; aucune
            // adresse transformée en lien ; Ctrl+C ou le menu copient, rien ne s'y écrit
            var lignes = LignesConfirmation(texte);
            var cadre = new Panel { Name = "Cadre", BackColor = Theme.Fond, Padding = new Padding(12, 10, 4, 10), Bounds = new Rectangle(xTexte, y, largeur - xTexte - marge, 2000) };
            cadre.Paint += (s, e) => { using (var p = new Pen(Theme.Bordure)) e.Graphics.DrawRectangle(p, 0, 0, cadre.Width - 1, cadre.Height - 1); };
            var zone = new RichTextBox
            {
                Name = "Texte", ReadOnly = true, Multiline = true, WordWrap = true, ScrollBars = RichTextBoxScrollBars.Vertical, DetectUrls = false,
                BorderStyle = BorderStyle.None, TabStop = false, ShortcutsEnabled = true, EnableAutoDragDrop = false, AllowDrop = false,
                BackColor = Theme.Fond, ForeColor = Theme.Texte, Font = corps, Dock = DockStyle.Fill
            };
            var menu = new ContextMenuStrip { Renderer = new RenduSombre(), Font = Theme.Petit };
            menu.Items.Add(en ? "Copy" : "Copier", null, (s, e) => zone.Copy());
            menu.Items.Add(en ? "Select all" : "Tout sélectionner", null, (s, e) => zone.SelectAll());
            zone.ContextMenuStrip = menu;
            cadre.Controls.Add(zone);
            f.Controls.Add(cadre);
            // Poignées créées dès la construction : la mise en forme et la mesure du contenu les demandent
            IntPtr poignee = zone.Handle;
            zone.Text = TexteZoneConfirmation(lignes);
            int debut = 0;
            foreach (var l in lignes)
            {
                int longueur = (l.Puce ? 2 : 0) + l.Texte.Length, retrait = l.Niveau == 2 ? 22 : 0;
                zone.Select(debut, longueur);
                zone.SelectionFont = l.Niveau == 0 ? gras : l.Niveau == 2 ? petit : corps;
                zone.SelectionColor = Theme.Texte;
                zone.SelectionIndent = l.Niveau == 0 ? 0 : l.Puce ? retrait : retrait + 18;
                zone.SelectionHangingIndent = l.Puce ? 18 : 0;
                zone.SelectionTabs = new[] { retrait + 18 };
                EspaceApres(zone, l.Niveau == 0 ? 160 : l.Niveau == 1 ? 80 : 20);
                if (l.Puce) { zone.Select(debut, 1); zone.SelectionColor = Theme.TexteDim; }
                debut += longueur + 1;
            }
            zone.Select(0, 0);
            Theme.DefilementSombre(zone);

            // Hauteur du contenu à la largeur de la zone (EM_REQUESTRESIZE), puis hauteur de la fenêtre bornée à 70 % de l'écran
            int contenu = 0;
            ContentsResizedEventHandler mesure = (s, e) => contenu = e.NewRectangle.Height;
            zone.ContentsResized += mesure;
            Theme.SendMessage(zone.Handle, 0x0441, IntPtr.Zero, IntPtr.Zero);
            zone.ContentsResized -= mesure;
            int voulu = (contenu > 0 ? contenu : int.MaxValue / 2) + cadre.Padding.Vertical + 4;
            int bordures = f.Height - f.ClientSize.Height, ecran = Screen.FromPoint(Control.MousePosition).WorkingArea.Height;
            int hZone = HauteurZoneConfirmation(voulu, bordures + y + 16 + hautPied, ecran);
            bool defile = hZone < voulu;
            cadre.Height = hZone;
            y += hZone + 16;

            // Pied : trait, « Continuer » et « Annuler » à droite, rappel de défilement à gauche quand tout ne tient pas
            var pied = new Panel { Name = "Pied", BackColor = Theme.Panneau, Bounds = new Rectangle(0, y, largeur, hautPied) };
            pied.Controls.Add(new Panel { BackColor = Theme.Bordure, Bounds = new Rectangle(0, 0, largeur, 1) });
            if (defile) pied.Controls.Add(new Label { Name = "Defiler", Text = en ? "Scroll to read everything." : "Faites défiler pour tout lire.", Font = petit, ForeColor = Theme.TexteDim, BackColor = Theme.Panneau, UseMnemonic = false, Bounds = new Rectangle(marge, 24, 220, 20) });
            var annuler = new BoutonConfirmation { Name = "Annuler", Text = en ? "Cancel" : "Annuler", DialogResult = DialogResult.Cancel, Font = corps, TabIndex = 0, Bounds = new Rectangle(largeur - marge - 110, 15, 110, 34) };
            int delai = affaiblit ? 2 : 1;
            var continuer = new BoutonConfirmation { Name = "Continuer", Text = TexteContinuer(en, delai), DialogResult = DialogResult.Yes, Font = corps, TabIndex = 1, Bounds = new Rectangle(largeur - marge - 110 - 10 - 130, 15, 130, 34) };
            pied.Controls.Add(annuler); pied.Controls.Add(continuer);
            f.Controls.Add(pied);
            f.ClientSize = new Size(largeur, y + hautPied);
            f.AcceptButton = annuler; f.CancelButton = annuler;
            // Centrée sur l'écran de la souris, comme CenterScreen, une fois sa hauteur connue
            f.Load += (s, e) =>
            {
                var z = Screen.FromPoint(Control.MousePosition).WorkingArea;
                f.Location = new Point(z.Left + Math.Max(0, (z.Width - f.Width) / 2), z.Top + Math.Max(0, (z.Height - f.Height) / 2));
            };
            // « Continuer » armé une seconde après l'affichage, et de nouveau après chaque retour au premier plan : un clic
            // préparé ou une fenêtre posée par-dessus juste avant ne tombe pas sur lui (audit de #69, S69-02, S69-03) ; 2 s
            // pour une commande qui affaiblit (A-1-2). Secondes restantes affichées sur le bouton (constat T-16)
            continuer.Enabled = false;
            int restant = delai;
            var armement = new System.Windows.Forms.Timer { Interval = 1000 };
            armement.Tick += (s, e) =>
            {
                restant--;
                if (restant > 0) { continuer.Text = TexteContinuer(en, restant); return; }
                armement.Stop();
                continuer.Text = TexteContinuer(en, 0);
                continuer.Enabled = true;
            };
            Action desarmer = () => { armement.Stop(); continuer.Enabled = false; restant = delai; continuer.Text = TexteContinuer(en, delai); };
            f.Activated += (s, e) => { desarmer(); armement.Start(); };
            f.Deactivate += (s, e) => desarmer();
            f.FormClosed += (s, e) => { armement.Dispose(); menu.Dispose(); };
            f.Shown += (s, e) => { annuler.Focus(); zone.Select(0, 0); };
            f.ActiveControl = annuler;
            return f;
        }

        public static void Afficher(Reponse r)
        {
            MessageBox.Show(L.T(r.Message), "deR4Tizer", MessageBoxButtons.OK, r.Ok ? MessageBoxIcon.Information : MessageBoxIcon.Error);
        }
    }

    // Bandeau du haut : logo, titre « glitch » et pastilles d'état
    class Entete : Control
    {
        public class Pastille
        {
            public string Texte;
            public Color Couleur;
            public bool Clignote;
        }

        readonly Image logo;
        public List<Pastille> Pastilles = new List<Pastille>();
        public bool Phase;

        // Indices des pastilles affichées dans `dispo` pixels (8 entre deux), dans leur ordre d'origine. S'il en manque, la
        // place d'une pastille « +N » de `largeurReste` est gardée, et elles sont prises par gravité décroissante (rouge,
        // jaune, autre), puis dans l'ordre : une pastille rouge ajoutée en fin de liste n'est jamais cachée derrière une
        // moins grave (relecture de #132, D2). Décision pure, testée
        public static List<int> PastillesVisibles(int[] largeurs, int[] gravites, int dispo, int largeurReste)
        {
            var tous = Enumerable.Range(0, largeurs.Length).ToList();
            int total = largeurs.Sum() + 8 * Math.Max(0, largeurs.Length - 1);
            if (total <= dispo) return tous;
            var pris = new List<int>();
            int place = largeurReste;
            foreach (int i in tous.OrderByDescending(i => gravites[i]))
            {
                if (place + largeurs[i] + 8 > dispo) break;
                place += largeurs[i] + 8;
                pris.Add(i);
            }
            pris.Sort();
            return pris;
        }

        // Gravité d'une pastille, d'après sa couleur : 2 rouge, 1 jaune, 0 autre
        public static int Gravite(Color c) { return c == Theme.Rouge ? 2 : c == Theme.Jaune ? 1 : 0; }

        public Entete()
        {
            Dock = DockStyle.Top;
            Height = 76;
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            logo = Theme.ImageApplication(48);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;
            using (var fond = new LinearGradientBrush(ClientRectangle, Theme.Melange(Theme.Fond, Theme.Panneau2, 0.7f), Theme.Fond, 90f))
                g.FillRectangle(fond, ClientRectangle);
            // Fines lignes de balayage
            using (var ligne = new Pen(Color.FromArgb(10, Theme.Cyan)))
                for (int y = 0; y < Height; y += 3) g.DrawLine(ligne, 0, y, Width, y);

            g.DrawImage(logo, 16, 14, 48, 48);
            const string titre = "deR4Tizer";
            TextRenderer.DrawText(g, titre, Theme.Titre, new Point(76, 9), Color.FromArgb(200, Theme.Magenta));
            TextRenderer.DrawText(g, titre, Theme.Titre, new Point(74, 8), Theme.Cyan);
            // Sous-titre traduit, sans capitales forcées (U0, docs/roadmap/interface.md)
            TextRenderer.DrawText(g, L.T("Surveillance des menaces réseau") + "  ·  v" + Commun.Version + "  ·  " + L.T("service système"), Theme.PetitGras,
                new Point(77, 47), Theme.TexteDim);

            // Pastilles alignées à droite, jamais sous le titre (U0, captures : elles le recouvraient). Celles qui ne tiennent
            // pas sont comptées dans une pastille « +N », de la couleur de la plus grave qu'elle cache
            int finTitre = 74 + TextRenderer.MeasureText(titre, Theme.Titre).Width + 12;
            var largeurs = Pastilles.Select(p => TextRenderer.MeasureText(p.Texte, Theme.PetitGras).Width + 30).ToArray();
            var indices = PastillesVisibles(largeurs, Pastilles.Select(p => Gravite(p.Couleur)).ToArray(), Width - 16 - finTitre,
                TextRenderer.MeasureText("+99", Theme.PetitGras).Width + 30);
            var visibles = indices.Select(i => Pastilles[i]).ToList();
            var cachees = Pastilles.Where((p, i) => !indices.Contains(i)).ToList();
            if (cachees.Count > 0)
            {
                int pire = cachees.Max(p => Gravite(p.Couleur));
                visibles.Add(new Pastille { Texte = "+" + cachees.Count, Couleur = pire == 2 ? Theme.Rouge : pire == 1 ? Theme.Jaune : Theme.TexteDim, Clignote = pire == 2 });
            }
            float x = Width - 16;
            foreach (var p in Enumerable.Reverse(visibles))
            {
                var taille = TextRenderer.MeasureText(p.Texte, Theme.PetitGras);
                float l = taille.Width + 30;
                x -= l;
                var r = new RectangleF(x, 26, l, 24);
                bool eteint = p.Clignote && !Phase;
                Color c = eteint ? Theme.Melange(p.Couleur, Theme.Fond, 0.55f) : p.Couleur;
                using (var chemin = Theme.Arrondi(r, 12))
                {
                    using (var b = new SolidBrush(Color.FromArgb(28, c))) g.FillPath(b, chemin);
                    using (var crayon = new Pen(Color.FromArgb(150, c))) g.DrawPath(crayon, chemin);
                }
                using (var b = new SolidBrush(c)) g.FillEllipse(b, x + 10, 34, 8, 8);
                TextRenderer.DrawText(g, p.Texte, Theme.PetitGras, new Rectangle((int)x + 22, 26, (int)l - 24, 24), c,
                    TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine);
                x -= 8;
            }

            // Trait néon dégradé cyan -> magenta
            using (var trait = new LinearGradientBrush(new Rectangle(0, Height - 2, Math.Max(1, Width), 2), Theme.Cyan, Theme.Magenta, 0f))
                g.FillRectangle(trait, 0, Height - 2, Width, 2);
        }
    }

    class Fenetre : Form, ISourceEtat, ISourceAlertes, ISourceReponses
    {
        // Jamais calculé ni lu sous jeton administrateur (audit de #307, S307-01) : dossier contrôlé par les programmes non
        // élevés du compte (redirection par HKCU, lien) ; la dernière alerte lue reste alors en mémoire, comme à l'écriture
        readonly string fichierLecture = Canal.EstAdmin() ? null : Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "deR4Tizer", "derniere-alerte-lue.txt");

        readonly Entete entete = new Entete();
        readonly Panel contenu = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Fond };
        readonly Label statut = new Label
        {
            Dock = DockStyle.Bottom, Height = 26, BackColor = Theme.Panneau, ForeColor = Theme.TexteDim, Font = Theme.Mono,
            TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(12, 0, 0, 0)
        };
        readonly List<BoutonNav> navigation = new List<BoutonNav>();
        readonly List<Control> pages = new List<Control>();
        BoutonNav navFlux, navAlertes, navIncidents, navChaines, navVie, navParefeu, navDemarrage, navBaseline, navExtensions, navBlocages, navQuarantaine, navMenaces;
        Control pageAlertes;
        readonly BoutonNeon btnService = new BoutonNeon("Démarrer le service", Theme.Vert);
        readonly BoutonNeon btnPanique = new BoutonNeon("◉ PANIQUE : couper Internet", Theme.Rouge);

        readonly Liste lvFlux = new Liste(), lvAlertes = new Liste(), lvBlocages = new Liste(), lvDemarrage = new Liste(), lvVie = new Liste(), lvMenaces = new Liste(),
                       lvChaines = new Liste(), lvBaseline = new Liste(), lvExtensions = new Liste(), lvQuarantaine = new Liste(), lvParefeu = new Liste();
        readonly CheckBox chkMasquerWindows = CaseNeon("Masquer les entrées signées Microsoft / Windows (sauf commande suspecte)", true);
        readonly CheckBox chkBlocageAuto = CaseNeon("Bloquer automatiquement au pare-feu les IP de Spamhaus DROP et de Feodo Tracker", false);
        readonly CheckBox chkListesRestreintes = CaseNeon("Utiliser aussi les listes non commerciales ou aux conditions non vérifiées (usage personnel uniquement)", false);
        readonly CheckBox chkRancongiciel = CaseNeon("Suspendre automatiquement un programme qui touche aux fichiers leurres (rançongiciel)", false);
        readonly Label lblMenaces = new Label { AutoSize = true, ForeColor = Theme.TexteDim, Font = Theme.Petit, Margin = new Padding(0, 8, 0, 0) };
        readonly Label lblBaseline = new Label { AutoSize = true, ForeColor = Theme.Texte, Font = Theme.PetitGras, Margin = new Padding(0, 8, 12, 0) };
        readonly Label detailAlerte = new Label
        {
            Dock = DockStyle.Bottom, Height = 92, BackColor = Theme.Panneau2, ForeColor = Theme.Texte, Font = Theme.Petit,
            Padding = new Padding(12, 8, 12, 8), Text = L.T("Sélectionnez une alerte pour voir la technique d'attaque et quoi faire.")
        };
        // Bandeau de la page Alertes : chaque collecte en panne ou désactivée expliquée (état, raison, conséquence)
        readonly Label bandeauCollectes = new Label
        {
            Dock = DockStyle.Top, AutoSize = false, Height = 0, BackColor = Theme.Panneau2, ForeColor = Theme.Texte, Font = Theme.Petit,
            Padding = new Padding(12, 6, 12, 6), Visible = false
        };
        readonly Label detailBaseline = new Label
        {
            Dock = DockStyle.Bottom, Height = 64, BackColor = Theme.Panneau2, ForeColor = Theme.Texte, Font = Theme.Petit, Padding = new Padding(12, 8, 12, 8)
        };
        readonly NotifyIcon icone = new NotifyIcon();
        readonly Icon iconeNormale = Theme.IconeZoneNotification(false), iconeAlerte = Theme.IconeZoneNotification(true),
            iconeNotification = Theme.IconeNotification();
        readonly System.Windows.Forms.Timer minuteur = new System.Windows.Forms.Timer { Interval = 2000 };
        readonly System.Windows.Forms.Timer clignotement = new System.Windows.Forms.Timer { Interval = 600 };

        List<EntreeDemarrage> demarrage = new List<EntreeDemarrage>();
        DateTime demarrageVu, menacesVu, configVu, baselineVu, extensionsVu, quarantaineVu, parefeuVu;
        bool majCase, paniqueActive;
        string etatVu = "", alertesVues = "", blocagesVus = "";
        // Dernier état lu et dernières alertes : la liste vide dit si des détections sont muettes (état des collectes)
        Etat dernierEtat;
        List<Alerte> alertesAffichees = new List<Alerte>();
        string couvertureVue;
        string derniereLue = "";
        HashSet<string> idsConnus;
        bool quitter, astuceMontree;
        readonly bool demarrerCache;

        public Fenetre(bool cache)
        {
            demarrerCache = cache;
            Text = "deR4Tizer " + Commun.Version;
            Icon = Theme.IconeApplication(32);
            Size = new Size(1360, 880);
            MinimumSize = new Size(960, 560);
            StartPosition = FormStartPosition.CenterScreen;
            Font = Theme.Petit;
            Theme.FenetreSombre(this);
            if (fichierLecture != null) try { derniereLue = File.ReadAllText(fichierLecture).Trim(); } catch { }
            var rendu = new RenduSombre();

            // ---------------- Connexions
            lvFlux.Colonnes("Score", 60, "Programme", 140, "Lancé par", 110, "PID", 60, "Destination", 280, "Port", 60,
                "Signataire du programme", 190, "Vu depuis", 170, "Raisons", 420);
            lvFlux.ContextMenuStrip = MenuContextuel(rendu,
                new ToolStripMenuItem("Bloquer (nom dans le fichier hosts, sinon IP au pare-feu)", null, (s, e) => BloquerFlux(false)),
                new ToolStripMenuItem("Bloquer l'IP au pare-feu", null, (s, e) => BloquerFlux(true)),
                new ToolStripSeparator(),
                new ToolStripMenuItem("Isoler ce programme du réseau", null, (s, e) => Agir(lvFlux, "isolerProgramme")),
                new ToolStripMenuItem("Suspendre le processus", null, (s, e) => Agir(lvFlux, "suspendre")),
                new ToolStripMenuItem("Reprendre le processus", null, (s, e) => Agir(lvFlux, "reprendre")),
                new ToolStripMenuItem("Tuer le processus", null, (s, e) => Agir(lvFlux, "tuer")),
                new ToolStripMenuItem("Mettre le programme en quarantaine", null, (s, e) => Agir(lvFlux, "quarantaine")),
                new ToolStripSeparator(),
                new ToolStripMenuItem("Ouvrir l'emplacement du programme", null, (s, e) => Emplacement(lvFlux)),
                new ToolStripMenuItem("Copier", null, (s, e) => Copier(lvFlux)));
            var pageFlux = Page("Connexions", "Flux sortants en direct. Survolez une ligne pour le chemin, la ligne de commande et l'origine du fichier ; clic droit pour bloquer ou réagir.", lvFlux);

            // ---------------- Alertes
            lvAlertes.Colonnes("Heure", 170, "Niveau", 85, "Programme", 140, "Destination", 260, "Port", 60, "Raisons", 520, "Chemin", 320);
            lvAlertes.ContextMenuStrip = MenuContextuel(rendu,
                new ToolStripMenuItem("Bloquer cette destination", null, (s, e) => BloquerAlerte()),
                new ToolStripMenuItem("Ne plus alerter pour ce comportement", null, (s, e) => ExceptionAlerte()),
                new ToolStripSeparator(),
                new ToolStripMenuItem("Isoler ce programme du réseau", null, (s, e) => Agir(lvAlertes, "isolerProgramme")),
                new ToolStripMenuItem("Suspendre le processus", null, (s, e) => Agir(lvAlertes, "suspendre")),
                new ToolStripMenuItem("Tuer le processus et ses enfants", null, (s, e) => Agir(lvAlertes, "tuerChaine")),
                new ToolStripMenuItem("Mettre le programme en quarantaine", null, (s, e) => Agir(lvAlertes, "quarantaine")),
                new ToolStripSeparator(),
                new ToolStripMenuItem("Ouvrir l'emplacement du programme", null, (s, e) => Emplacement(lvAlertes)),
                new ToolStripMenuItem("Copier", null, (s, e) => Copier(lvAlertes)));
            lvAlertes.SelectedIndexChanged += (s, e) => DetaillerAlerte();
            pageAlertes = Page("Alertes", "Critique : menace avérée. Alerte : comportement suspect. Info : première fois qu'un programme fait quelque chose.", lvAlertes);
            lvAlertes.Parent.Controls.Add(detailAlerte);
            lvAlertes.Parent.Controls.Add(bandeauCollectes);
            lvAlertes.Parent.Resize += (s, e) => AjusterBandeau();

            // ---------------- Chaînes de processus
            lvChaines.Colonnes("Processus", 330, "PID", 70, "Score", 70, "Raisons", 560, "Ligne de commande", 520);
            lvChaines.ContextMenuStrip = MenuContextuel(rendu,
                new ToolStripMenuItem("Tuer ce processus et toute sa descendance", null, (s, e) => Agir(lvChaines, "tuerChaine")),
                new ToolStripMenuItem("Suspendre le processus", null, (s, e) => Agir(lvChaines, "suspendre")),
                new ToolStripMenuItem("Mettre le programme en quarantaine", null, (s, e) => Agir(lvChaines, "quarantaine")),
                new ToolStripMenuItem("Isoler ce programme du réseau", null, (s, e) => Agir(lvChaines, "isolerProgramme")),
                new ToolStripSeparator(),
                new ToolStripMenuItem("Ouvrir l'emplacement du programme", null, (s, e) => Emplacement(lvChaines)),
                new ToolStripMenuItem("Copier", null, (s, e) => Copier(lvChaines)));
            var pageChaines = Page("Chaînes de processus", "Qui a lancé quoi. Le score s'additionne sur toute la chaîne : une suite d'actions banales une à une devient visible. Alerte au-delà de 12.", lvChaines);

            // ---------------- Vie privée et accès
            lvVie.Colonnes("Élément", 220, "Programme", 170, "Détail", 420, "Depuis / dernière fois", 340, "Signataire", 180);
            lvVie.ContextMenuStrip = MenuContextuel(rendu,
                new ToolStripMenuItem("Ouvrir l'emplacement du programme", null, (s, e) => Emplacement(lvVie)),
                new ToolStripMenuItem("Copier", null, (s, e) => Copier(lvVie)));
            var pageVie = Page("Vie privée et accès", "Caméra, micro, prise en main à distance et ports ouverts sur le réseau.", lvVie);

            // ---------------- Pare-feu et exposition à Internet
            lvParefeu.Colonnes("Élément", 330, "Détail", 520, "Programme", 230, "Quand", 300);
            lvParefeu.ContextMenuStrip = MenuContextuel(rendu, new ToolStripMenuItem("Copier", null, (s, e) => Copier(lvParefeu)));
            var pageParefeu = Page("Pare-feu et exposition à Internet", "Paquets entrants venus d'Internet (journal du pare-feu) et changements de règles avec le programme qui les a faits.", lvParefeu);

            // ---------------- Démarrage automatique
            lvDemarrage.Colonnes("Catégorie", 160, "Nom", 260, "Commande", 420, "Signataire", 180, "Remarque", 220, "Vu depuis", 150);
            lvDemarrage.ContextMenuStrip = MenuContextuel(rendu,
                new ToolStripMenuItem("Mettre la cible en quarantaine", null, (s, e) => Agir(lvDemarrage, "quarantaine")),
                new ToolStripMenuItem("Ouvrir l'emplacement du fichier", null, (s, e) => Emplacement(lvDemarrage)),
                new ToolStripMenuItem("Copier", null, (s, e) => Copier(lvDemarrage)));
            chkMasquerWindows.CheckedChanged += (s, e) => RemplirDemarrage();
            var pageDemarrage = Page("Démarrage automatique", "Tout ce qui se lance avec Windows. Une entrée nouvelle ou modifiée déclenche une alerte.", lvDemarrage, chkMasquerWindows);

            // ---------------- Baseline de sécurité
            lvBaseline.Colonnes("Règle", 420, "État", 120, "Actuel", 170, "Attendu", 170, "Compatibilité", 420);
            lvBaseline.SelectedIndexChanged += (s, e) => DetaillerRegle();
            var btnRecommande = new BoutonNeon("Appliquer le profil recommandé", Theme.Cyan);
            btnRecommande.Click += (s, e) => OperationBaseline("appliquer", "recommandé", ActionsProtection.QuestionRecommande);
            var btnRenforce = new BoutonNeon("Appliquer le profil renforcé…", Theme.Magenta);
            btnRenforce.Click += (s, e) => OperationBaseline("appliquer", "renforcé", ActionsProtection.QuestionRenforce);
            var btnSelection = new BoutonNeon("Appliquer la sélection", Theme.Cyan);
            btnSelection.Click += (s, e) => OperationBaseline("appliquer", ReglesSelectionnees(), null);
            var btnAnnulerSel = new BoutonNeon("Annuler la sélection", Theme.TexteDim);
            btnAnnulerSel.Click += (s, e) => OperationBaseline("annuler", ReglesSelectionnees(), ActionsProtection.QuestionAnnulerRegles);
            var btnToutAnnuler = new BoutonNeon("Tout annuler", Theme.TexteDim);
            btnToutAnnuler.Click += (s, e) => OperationBaseline("annuler", "recommandé,renforcé", ActionsProtection.QuestionToutAnnuler);
            var btnReevaluer = new BoutonNeon("Réévaluer", Theme.TexteDim);
            btnReevaluer.Click += (s, e) => OperationBaseline("evaluer", "", null);
            var pageBaseline = Page("Baseline de sécurité", "Inspirée des baselines Intune et Microsoft, appliquée par la stratégie de groupe locale. La journalisation est appliquée automatiquement ; le reste à votre demande.",
                lvBaseline, lblBaseline, btnRecommande, btnRenforce, btnSelection, btnAnnulerSel, btnToutAnnuler, btnReevaluer);
            lvBaseline.Parent.Controls.Add(detailBaseline);

            // ---------------- Extensions de navigateur
            lvExtensions.Colonnes("Navigateur", 150, "Extension", 280, "Version", 120, "Permissions", 640, "Vue depuis", 150);
            lvExtensions.ContextMenuStrip = MenuContextuel(rendu, new ToolStripMenuItem("Copier", null, (s, e) => Copier(lvExtensions)));
            var pageExtensions = Page("Extensions de navigateur", "Une extension avec des permissions sensibles peut lire vos pages, vos cookies ou vos saisies. Une nouvelle extension déclenche une alerte.", lvExtensions);

            // ---------------- Blocages
            lvBlocages.Colonnes("Type", 140, "Cible", 380, "Raison", 420, "Date", 160);
            var btnDebloquer = new BoutonNeon("Débloquer la sélection", Theme.Cyan);
            btnDebloquer.Click += (s, e) => DebloquerSelection();
            var btnTout = new BoutonNeon("Tout débloquer", Theme.Magenta);
            btnTout.Click += (s, e) => ToutDebloquer();
            var pageBlocages = Page("Blocages", "Domaines redirigés vers 127.0.0.1 (fichier hosts), IP bloquées et programmes isolés au pare-feu.", lvBlocages,
                btnDebloquer, btnTout);

            // ---------------- Quarantaine
            lvQuarantaine.Colonnes("Date", 160, "Fichier d'origine", 560, "Raison", 380, "Taille", 110);
            var btnRestaurer = new BoutonNeon("Restaurer la sélection", Theme.Cyan);
            btnRestaurer.Click += (s, e) =>
            {
                if (lvQuarantaine.SelectedItems.Count == 0) return;
                if (ActionsProtection.Restaurer(lvQuarantaine.SelectedItems[0].Tag as ElementQuarantaine, false)) quarantaineVu = DateTime.MinValue;
            };
            // Repli : si la restauration à l'emplacement d'origine est refusée (le propriétaire n'a pas de session
            // ouverte, emplacement du système), le service restaure dans son propre dossier
            var btnRestaurerRepli = new BoutonNeon("Restaurer dans le dossier de deR4Tizer", Theme.Cyan);
            btnRestaurerRepli.Click += (s, e) =>
            {
                if (lvQuarantaine.SelectedItems.Count == 0) return;
                if (ActionsProtection.Restaurer(lvQuarantaine.SelectedItems[0].Tag as ElementQuarantaine, true)) quarantaineVu = DateTime.MinValue;
            };
            var pageQuarantaine = Page("Quarantaine", "Fichiers retirés de leur emplacement et rendus inexécutables. Ils peuvent être restaurés.", lvQuarantaine, btnRestaurer, btnRestaurerRepli);

            // ---------------- Listes de menaces et réponses automatiques
            lvMenaces.Colonnes("Source", 260, "Type", 90, "Confiance", 100, "Entrées", 90, "Mise à jour", 140, "Licence", 330, "Statut", 380);
            var btnMaj = new BoutonNeon("Mettre à jour maintenant", Theme.Cyan);
            btnMaj.Click += (s, e) => ActionsProtection.MajMenaces();
            chkBlocageAuto.CheckedChanged += (s, e) => ChangerReglage(chkBlocageAuto, "BlocageAutoMenaces");
            chkRancongiciel.CheckedChanged += (s, e) => ChangerReglage(chkRancongiciel, "ReponseAutoRancongiciel");
            chkListesRestreintes.CheckedChanged += (s, e) => ChangerReglage(chkListesRestreintes, "ListesRestreintes");
            var pageMenaces = Page("Menaces et réponses automatiques", "Listes open source téléchargées toutes les 12 h par le service, et réactions automatiques.",
                lvMenaces, btnMaj, chkBlocageAuto, chkRancongiciel, chkListesRestreintes, lblMenaces);

            // ---------------- Navigation
            const int largeurNav = 230;
            var nav = new Panel { Dock = DockStyle.Left, Width = largeurNav, BackColor = Theme.Fond };
            var liens = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, Padding = new Padding(0, 10, 0, 0), AutoScroll = true };
            // Les liens prennent la largeur visible : quand la barre verticale apparaît (petite fenêtre),
            // ils rétrécissent au lieu de faire apparaître une barre horizontale
            liens.ClientSizeChanged += (s, e) => { foreach (Control c in liens.Controls) c.Width = liens.ClientSize.Width; };
            navFlux = Lien(liens, "Connexions", pageFlux, largeurNav);
            var pageTrafic = new PageTrafic();
            contenu.Controls.Add(pageTrafic);
            pages.Add(pageTrafic);
            Lien(liens, "Trafic", pageTrafic, largeurNav);
            navAlertes = Lien(liens, "Alertes", pageAlertes, largeurNav);
            var pageIncidents = new PageIncidents();
            contenu.Controls.Add(pageIncidents);
            pages.Add(pageIncidents);
            navIncidents = Lien(liens, "Incidents", pageIncidents, largeurNav);
            var pageSiem = new PageSiem();
            contenu.Controls.Add(pageSiem);
            pages.Add(pageSiem);
            Lien(liens, "Événements", pageSiem, largeurNav);
            var pageDetection = new PageDetection();
            contenu.Controls.Add(pageDetection);
            pages.Add(pageDetection);
            Lien(liens, "Détection", pageDetection, largeurNav);
            var pageReseau = new PageReseau();
            contenu.Controls.Add(pageReseau);
            pages.Add(pageReseau);
            Lien(liens, "Réseau local", pageReseau, largeurNav);
            navChaines = Lien(liens, "Chaînes", pageChaines, largeurNav);
            navVie = Lien(liens, "Vie privée", pageVie, largeurNav);
            navParefeu = Lien(liens, "Pare-feu", pageParefeu, largeurNav);
            navDemarrage = Lien(liens, "Démarrage auto", pageDemarrage, largeurNav);
            navBaseline = Lien(liens, "Baseline", pageBaseline, largeurNav);
            navExtensions = Lien(liens, "Extensions", pageExtensions, largeurNav);
            navBlocages = Lien(liens, "Blocages", pageBlocages, largeurNav);
            navQuarantaine = Lien(liens, "Quarantaine", pageQuarantaine, largeurNav);
            // Actions de réponse qui durent, leurs relances et leur récupération (PR 6.7b)
            var pageReponses = new PageReponses();
            contenu.Controls.Add(pageReponses);
            pages.Add(pageReponses);
            // Clé française, traduite par BoutonNav : « --page Réponses en cours » ouvre aussi cette page en anglais (U0, captures)
            Lien(liens, "Réponses en cours", pageReponses, largeurNav);
            navMenaces = Lien(liens, "Menaces", pageMenaces, largeurNav);
            var pageSante = new PageSante();
            contenu.Controls.Add(pageSante);
            pages.Add(pageSante);
            Lien(liens, "Santé", pageSante, largeurNav);
            var pageReglages = new PageReglages();
            contenu.Controls.Add(pageReglages);
            pages.Add(pageReglages);
            Lien(liens, "Réglages", pageReglages, largeurNav);
            navFlux.CouleurBadge = navBlocages.CouleurBadge = navMenaces.CouleurBadge = navQuarantaine.CouleurBadge = Theme.Cyan;

            var actions = new FlowLayoutPanel { Dock = DockStyle.Bottom, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, Padding = new Padding(18, 8, 0, 14) };
            var btnJournal = new BoutonNeon("Journal du service", Theme.TexteDim);
            btnJournal.Click += (s, e) => Ouvrir(Path.Combine(Commun.Dossier, "journal.txt"));
            var btnDonnees = new BoutonNeon("Dossier des données", Theme.TexteDim);
            btnDonnees.Click += (s, e) => Ouvrir(Commun.Dossier);
            btnService.Click += (s, e) => DemarrerService();
            btnPanique.Click += (s, e) => Panique();
            btnPanique.Margin = new Padding(0, 0, 8, 14);
            actions.Controls.AddRange(new Control[] { btnPanique, btnService, btnJournal, btnDonnees });
            var separation = new Panel { Dock = DockStyle.Right, Width = 1, BackColor = Theme.Bordure };
            nav.Controls.Add(liens);
            nav.Controls.Add(actions);
            nav.Controls.Add(separation);

            Controls.Add(contenu);
            Controls.Add(nav);
            Controls.Add(statut);
            Controls.Add(entete);
            // Page d'ouverture : --page <nom> (ex. --page Alertes), sinon Connexions
            int iPage = Array.IndexOf(Environment.GetCommandLineArgs(), "--page");
            string pageDemandee = iPage > 0 && iPage + 1 < Environment.GetCommandLineArgs().Length ? Environment.GetCommandLineArgs()[iPage + 1] : null;
            var lienInitial = navigation.FirstOrDefault(b => pageDemandee != null && (b.Cle.StartsWith(pageDemandee, StringComparison.OrdinalIgnoreCase) || b.Text.StartsWith(pageDemandee, StringComparison.OrdinalIgnoreCase)));
            if (lienInitial != null) lienInitial.PerformClick(); else Afficher(navFlux, pageFlux);

            // Zone de notification
            icone.Icon = iconeNormale;
            icone.Text = "deR4Tizer";
            icone.Visible = true;
            icone.ContextMenuStrip = MenuContextuel(rendu,
                new ToolStripMenuItem("Ouvrir", null, (s, e) => Montrer(null, null)),
                new ToolStripMenuItem("Quitter", null, (s, e) => { if (ConfirmerQuitter()) { quitter = true; Close(); } }));
            icone.DoubleClick += (s, e) => Montrer(null, null);
            icone.BalloonTipClicked += (s, e) => Montrer(navAlertes, pageAlertes);

            minuteur.Tick += (s, e) => Rafraichir();
            minuteur.Start();
            clignotement.Tick += (s, e) =>
            {
                entete.Phase = !entete.Phase;
                if (entete.Pastilles.Any(p => p.Clignote)) entete.Invalidate();
            };
            clignotement.Start();
            Rafraichir();
        }

        // ------------------------------------------------------------ construction

        static CheckBox CaseNeon(string texte, bool coche)
        {
            return new CheckBox
            {
                Text = L.T(texte), Checked = coche, AutoSize = true, ForeColor = Theme.Texte, Font = Theme.Petit,
                FlatStyle = FlatStyle.Flat, Margin = new Padding(4, 6, 12, 0), Cursor = Cursors.Hand
            };
        }

        static ContextMenuStrip MenuContextuel(ToolStripRenderer rendu, params ToolStripItem[] items)
        {
            var m = new ContextMenuStrip { Renderer = rendu, Font = Theme.Petit };
            foreach (var item in items) item.Text = L.T(item.Text);
            m.Items.AddRange(items);
            return m;
        }

        // Page : titre, description, barre d'outils facultative et liste encadrée
        Control Page(string titre, string description, Liste liste, params Control[] outils)
        {
            var t = new TableLayoutPanel
            {
                Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4, BackColor = Theme.Fond, Padding = new Padding(22, 14, 22, 16), Visible = false
            };
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            t.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            t.Controls.Add(Theme.TitreDePage(L.T(titre), new Padding(0, 0, 0, 2)), 0, 0);
            t.Controls.Add(new Label { Text = L.T(description), Font = Theme.Petit, ForeColor = Theme.TexteDim, AutoSize = true, Margin = new Padding(0, 0, 0, 10) }, 0, 1);
            var barre = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, Margin = new Padding(0, 0, 0, 6), WrapContents = true };
            barre.Controls.AddRange(outils);
            t.Controls.Add(barre, 0, 2);
            var cadre = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bordure, Padding = new Padding(1), Margin = Padding.Empty };
            cadre.Controls.Add(liste);
            t.Controls.Add(cadre, 0, 3);
            contenu.Controls.Add(t);
            pages.Add(t);
            return t;
        }

        BoutonNav Lien(FlowLayoutPanel liens, string texte, Control page, int largeur)
        {
            var b = new BoutonNav(texte, largeur - 1);
            b.Click += (s, e) => Afficher(b, page);
            liens.Controls.Add(b);
            navigation.Add(b);
            return b;
        }

        void Afficher(BoutonNav bouton, Control page)
        {
            foreach (var b in navigation) b.Actif = b == bouton;
            foreach (var p in pages) p.Visible = p == page;
            MarquerLues();
        }

        protected override void SetVisibleCore(bool value)
        {
            // Démarrage en arrière-plan : la fenêtre ne s'affiche pas tant qu'on ne l'ouvre pas
            if (demarrerCache && !IsHandleCreated) { CreateHandle(); value = false; }
            base.SetVisibleCore(value);
        }

        // « Quitter » dit la vérité : relance par la tâche planifiée posée avec le lancement à l'ouverture de session (PR 4.5b)
        static bool ConfirmerQuitter()
        {
            bool relance = false;
            try
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"))
                    relance = k != null && k.GetValue("deR4Tizer") != null;
            }
            catch { }
            string texte = L.En
                ? (relance
                    ? "The interface will restart within 5 minutes. Monitoring and alert forwarding continue. If it stays closed, deR4Tizer records an alert.\n\nQuit?"
                    : "Monitoring and alert forwarding continue, without local notifications.\n\nQuit?")
                : (relance
                    ? "L'interface se relancera dans 5 minutes au plus. La surveillance et la remontée continuent. Si elle reste fermée, deR4Tizer enregistre une alerte.\n\nQuitter ?"
                    : "La surveillance et la remontée continuent, sans notification locale.\n\nQuitter ?");
            return MessageBox.Show(texte, "deR4Tizer", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes;
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!quitter && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
                if (!astuceMontree)
                {
                    Notifier("deR4Tizer", L.T("L'interface reste dans la zone de notification. Le service, lui, tourne en permanence."), ToolTipIcon.Info);
                    astuceMontree = true;
                }
                return;
            }
            icone.Visible = false;
            base.OnFormClosing(e);
        }

        // Coquille du pilote, quand elle est ouverte : « Ouvrir », double-clic et clic sur une notification la montrent, sur la
        // page demandée, au lieu de réafficher cette fenêtre (qui reprendrait la page hébergée : relecture de #133, R3)
        Action<string> pilote;
        public void Rattacher(Action<string> montrer) { pilote = montrer; }
        // Bascule (B1) : la coquille construite au premier geste se rattache elle-même ; on lui repasse ce geste
        public void RejouerPilote(string cle) { if (pilote != null) pilote(cle); }
        // Repli au premier geste (B1, relecture de #156, constat 2) : cette fenêtre se montre comme interface classique
        public void MontrerClassique() { Montrer(null, null); }

        // Seconde instance (B2) : comme « Ouvrir » de la zone de notification (la coquille si elle est rattachée, sinon
        // cette fenêtre)
        public void MontrerDemande() { if (!IsDisposed) Montrer(null, null); }

        // Fin de session et gestionnaire de redémarrage (correctif de B1) : sous la coquille, la boucle de messages est celle
        // de WPF, et la boucle WinForms qui fermait l'interface à la fin de la session ne tourne plus. Sans ce relais,
        // l'interface restait ouverte quand Windows Installer demandait de la fermer (réparation, mise à jour) : fichier
        // tenu, redémarrage du poste demandé (vu deux fois en VM, événement 1074 de msiexec). WM_ENDSESSION accordé :
        // fermeture complète, comme « Quitter »
        public Action FinSession;
        protected override void WndProc(ref Message m)
        {
            const int WM_ENDSESSION = 0x0016;
            base.WndProc(ref m);
            if (m.Msg == WM_ENDSESSION && m.WParam != IntPtr.Zero && FinSession != null) FinSession();
        }
        public void QuitterTout() { quitter = true; Close(); }
        // Repli (B1) : la nouvelle interface n'a pas pu démarrer, l'interface classique le dit dans la zone de notification
        public void Signaler(string texte) { icone.ShowBalloonTip(8000, "deR4Tizer", texte, ToolTipIcon.Warning); }
        // Repli (B1) : la fenêtre cachée du pilote, créée avant l'échec, est libérée (icône, minuteurs) avant d'ouvrir
        // l'interface classique ; sinon deux icônes et deux rafraîchissements (audit de #156, S156-01)
        public void Liberer()
        {
            minuteur.Stop(); clignotement.Stop();
            icone.Visible = false; icone.Dispose();
            Dispose();
        }

        void Montrer(BoutonNav bouton, Control page)
        {
            if (pilote != null) { pilote(bouton != null ? bouton.Cle : null); MarquerLues(); return; }
            Show();
            if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
            Activate();
            if (bouton != null) Afficher(bouton, page);
            MarquerLues();
        }

        // ------------------------------------------------------------ rafraîchissement

        void Rafraichir()
        {
            ServiceControllerStatus? etatService = null;
            try { using (var sc = new ServiceController(Commun.NomService)) etatService = sc.Status; } catch { }
            btnService.Visible = etatService != null && etatService != ServiceControllerStatus.Running;
            var pastilles = new List<Entete.Pastille>();
            pastilles.Add(etatService == ServiceControllerStatus.Running
                ? new Entete.Pastille { Texte = L.T("SERVICE EN LIGNE"), Couleur = Theme.Vert }
                : new Entete.Pastille { Texte = etatService == null ? L.T("SERVICE NON INSTALLÉ") : L.T("SERVICE") + " " + L.T(Traduire(etatService.Value)).ToUpperInvariant(), Couleur = Theme.Rouge, Clignote = true });

            DateTime d0;
            var etat = Commun.Lire<Etat>("etat.json");
            // Pied de la coquille : vert seulement service en marche avec un état lisible et récent (relecture de la refonte, défaut 2)
            santeService = Sante(etatService, etat, DateTime.Now);
            // « SERVICE EN LIGNE » seul ne dirait rien de ce qu'il surveille : les pastilles de risque ont disparu (audit de #105, S105-02)
            if (etat == null && etatService == ServiceControllerStatus.Running)
                pastilles.Add(new Entete.Pastille { Texte = L.T("ÉTAT ILLISIBLE : SERVICE OU DROITS DU COMPTE À VÉRIFIER"), Couleur = Theme.Jaune });
            if (etat != null)
            {
                pastilles.Add(etat.JournalDnsActif
                    ? new Entete.Pastille { Texte = L.T("SITES IDENTIFIÉS") + " : " + etat.IpConnues.ToString("N0"), Couleur = Theme.Cyan }
                    : new Entete.Pastille { Texte = L.T("NOMS DES SITES INCONNUS (JOURNAL DNS INACTIF)"), Couleur = Theme.Jaune });
                pastilles.Add(new Entete.Pastille
                {
                    Texte = L.T("PROCESSUS") + " : " + (etat.SourceProcessus == "Sysmon" ? "SYSMON" : etat.SourceProcessus == "Audit 4688" ? "AUDIT 4688" : etat.SourceProcessus == "WMI" ? "WMI" : "—"),
                    Couleur = etat.SourceProcessus == "aucune" ? Theme.Jaune : Theme.Cyan
                });
                var actifs = (etat.Peripheriques ?? new List<UsagePeripherique>()).Where(u => u.EnCours).ToList();
                // « OFF » seulement si le magasin des consentements est lu : sinon rien ne prouve que la caméra est éteinte
                pastilles.Add(actifs.Count > 0
                    ? new Entete.Pastille { Texte = string.Join(" + ", actifs.Select(u => u.Peripherique.ToUpperInvariant() + " : " + u.Programme)), Couleur = Theme.Rouge, Clignote = true }
                    : Couverture.CamMicLue(etat)
                        ? new Entete.Pastille { Texte = "CAM / MIC OFF", Couleur = Theme.TexteDim }
                        : new Entete.Pastille { Texte = L.T("CAM / MIC : COLLECTE INDISPONIBLE"), Couleur = Theme.Jaune });
                // Collectes en panne : jaune (rien d'avéré), jamais rouge ; le détail est dans la page Alertes
                var enPanne = Couverture.Pastille(etat);
                // Phase 4 : une seule pastille pour un même fait ; le rouge seulement si Defender est aveugle ; état trop vieux dit en clair (S104-14)
                int niveauSante = VueSante.NiveauPastille(etat, DateTime.Now);
                if (niveauSante > 0) pastilles.Add(new Entete.Pastille { Texte = VueSante.TextePastille(niveauSante) + (enPanne != "" ? " — " + enPanne : ""), Couleur = niveauSante == 2 ? Theme.Rouge : Theme.Jaune });
                else if (enPanne != "") pastilles.Add(new Entete.Pastille { Texte = enPanne, Couleur = Theme.Jaune });
                if (VueSante.EtatAncien(etat, DateTime.Now)) pastilles.Insert(0, new Entete.Pastille { Texte = L.T("ÉTAT ANCIEN : SERVICE À VÉRIFIER"), Couleur = Theme.Jaune });
                // Échec fermé côté service : configuration et secrets ignorés tant que les droits ne sont pas vérifiés
                if (!string.IsNullOrEmpty(etat.ProtectionDonnees))
                    pastilles.Insert(0, new Entete.Pastille { Texte = L.T("DONNÉES NON PROTÉGÉES : RÉGLAGES IGNORÉS"), Couleur = Theme.Rouge, Clignote = true });
                var def = etat.Defender;
                if (def != null && def.Disponible)
                    pastilles.Add(def.TempsReel && def.Antivirus
                        ? new Entete.Pastille { Texte = def.ProtectionFalsification ? "DEFENDER OK" : L.T("DEFENDER (FALSIFICATION OFF)"), Couleur = def.ProtectionFalsification ? Theme.Vert : Theme.Jaune }
                        : new Entete.Pastille { Texte = L.T("DEFENDER DÉSACTIVÉ"), Couleur = Theme.Rouge, Clignote = true });
                else if (Couverture.DefenderPasEncoreLu(etat))
                    // Premier relevé au démarrage du PC : pas encore lu, ce n'est pas une panne
                    pastilles.Add(new Entete.Pastille { Texte = L.T("DEFENDER : LECTURE EN COURS"), Couleur = Theme.TexteDim });
                else
                    // État illisible : ni « OK » ni « désactivé », c'est dit (phase 3.4)
                    pastilles.Add(new Entete.Pastille { Texte = L.T("DEFENDER : ÉTAT ILLISIBLE"), Couleur = Theme.Jaune });
                if (etat.Exposition != null && etat.Exposition.Exposee)
                    pastilles.Insert(1, new Entete.Pastille { Texte = L.T("PC EXPOSÉ À INTERNET"), Couleur = Theme.Rouge, Clignote = true });
                // IPv6 globale seule, sources bloquées seules, pare-feu désactivé ou ouvert : orange, sans clignoter (U5c-2,
                // décision du mainteneur, Q2)
                else if (VueParefeuFluent.ASurveiller(etat.Exposition))
                    pastilles.Insert(1, new Entete.Pastille { Texte = L.T("EXPOSITION À SURVEILLER"), Couleur = Theme.Jaune });
                // État effectif publié par le service, compté sur les règles du pare-feu (PR 6.7b) : « incertain » se dit,
                // et « Rétablir Internet » reste offert
                paniqueActive = etat.Panique;
                btnPanique.Text = VueReponses.TexteBoutonPanique(etat);
                string pastillePanique = VueReponses.PastillePanique(etat);
                if (pastillePanique != null)
                    pastilles.Insert(0, new Entete.Pastille { Texte = pastillePanique, Couleur = etat.PaniqueEtat == "incertaine" ? Theme.Jaune : Theme.Rouge, Clignote = etat.PaniqueEtat != "incertaine" });
                if (etat.BureauADistance) pastilles.Add(new Entete.Pastille { Texte = L.T("BUREAU À DISTANCE ACTIF"), Couleur = Theme.Rouge, Clignote = true });
                if (etat.OutilsDistants != null && etat.OutilsDistants.Count > 0)
                    pastilles.Add(new Entete.Pastille { Texte = L.T("PRISE EN MAIN") + " : " + string.Join(", ", etat.OutilsDistants.Select(o => o.Nom).Distinct()), Couleur = Theme.Rouge, Clignote = true });

                // Seules les détections muettes par panne : celles coupées par un réglage voulu ne sont pas une alarme
                int muettes = Couverture.ReglesEnPanne(etat).Count;
                statut.Text = "▸ " + L.T("mis à jour") + " " + etat.MisAJour + "   ▸ " + L.T("service démarré le") + " " + etat.Demarrage + "   ▸ v" + (etat.Version ?? "?")
                    + (etat.JournalDnsActif ? "" : "   ▸ " + L.T("journal DNS inactif : impossible de repérer les IP contactées directement"))
                    + (muettes == 0 ? "" : "   ▸ " + string.Format(L.T("{0} détection(s) sans collecte (détail : page Alertes)"), muettes));
                navVie.Badge = actifs.Count + (etat.OutilsDistants ?? new List<OutilDistant>()).Count + (etat.BureauADistance ? 1 : 0);
                navVie.CouleurBadge = Theme.Rouge;
                navVie.TexteBadge = navVie.Badge > 0 ? "LIVE" : null;
                if (etat.MisAJour != etatVu)
                {
                    etatVu = etat.MisAJour;
                    RemplirFlux(etat.Flux ?? new List<FluxInfo>());
                    RemplirVie(etat);
                    RemplirChaines(etat.Chaines ?? new List<Chaine>());
                    exposition = etat.Exposition;
                    parefeuVu = DateTime.MinValue;
                }
            }

            d0 = DateFichier("parefeu.json");
            if (d0 != parefeuVu)
            {
                parefeuVu = d0;
                RemplirParefeu(exposition, Commun.Lire<List<EvenementRegle>>("parefeu.json") ?? new List<EvenementRegle>());
            }

            d0 = DateFichier("baseline.json");
            if (d0 != baselineVu)
            {
                baselineVu = d0;
                RemplirBaseline(Commun.Lire<EtatBaseline>("baseline.json"));
            }
            d0 = DateFichier("extensions.json");
            if (d0 != extensionsVu)
            {
                extensionsVu = d0;
                RemplirExtensions(Commun.Lire<List<Extension>>("extensions.json") ?? new List<Extension>());
            }
            d0 = DateFichier("quarantaine.json");
            if (d0 != quarantaineVu)
            {
                quarantaineVu = d0;
                RemplirQuarantaine(Commun.Lire<List<ElementQuarantaine>>("quarantaine.json") ?? new List<ElementQuarantaine>());
            }

            DateTime d = DateFichier("menaces.json");
            if (d != menacesVu)
            {
                menacesVu = d;
                RemplirMenaces(Commun.Lire<InfosMenaces>("menaces.json"));
            }
            var bl = Commun.Lire<EtatBaseline>("baseline.json");
            var auditFichiers = bl == null || bl.Regles == null ? null : bl.Regles.FirstOrDefault(r => r.Id == "audit.fichiers");
            if (auditFichiers != null && auditFichiers.Etat != "conforme")
                pastilles.Add(new Entete.Pastille { Texte = L.T("VOL DE DONNÉES NON SURVEILLÉ (AUDIT INACTIF)"), Couleur = Theme.Jaune, Clignote = true });
            var infos = Commun.Lire<InfosMenaces>("menaces.json");
            if (infos != null)
                pastilles.Add(new Entete.Pastille { Texte = L.T("Listes de menaces") + " : " + (infos.TotalIp + infos.TotalReseaux).ToString("N0") + " IP · " + infos.TotalDomaines.ToString("N0") + " " + L.T("domaines"), Couleur = Theme.Magenta });
            // Noms de programmes et d'outils venus du service : neutralisés aussi dans l'en-tête d'aujourd'hui (relecture de #134)
            foreach (var p in pastilles) p.Texte = Canal.Visible(p.Texte);
            entete.Pastilles = pastilles;
            entete.Invalidate();

            d = DateFichier("demarrage.json");
            if (d != demarrageVu)
            {
                demarrageVu = d;
                demarrage = Commun.Lire<List<EntreeDemarrage>>("demarrage.json") ?? new List<EntreeDemarrage>();
                RemplirDemarrage();
            }
            d = DateFichier("config.json");
            if (d != configVu)
            {
                configVu = d;
                bool illisible;
                var config = ActionsProtection.LireConfig(out illisible);
                majCase = true;
                // Illisible : cases grisées, état inconnu dit ; jamais un défaut montré comme s'il était lu (S139-02)
                chkBlocageAuto.Enabled = chkRancongiciel.Enabled = chkListesRestreintes.Enabled = !illisible;
                if (!illisible)
                {
                    chkBlocageAuto.Checked = config.BlocageAutoMenaces;
                    chkRancongiciel.Checked = config.ReponseAutoRancongiciel;
                    chkListesRestreintes.Checked = config.ListesRestreintes;
                }
                configIllisible = illisible;
                configLue = illisible ? null : config;
                majCase = false;
                LibelleMenaces();
            }

            var alertes = Commun.Lire<List<Alerte>>("alertes.json") ?? new List<Alerte>();
            string cleAlertes = alertes.Count + "|" + (alertes.Count > 0 ? alertes[alertes.Count - 1].Id : "");
            dernierEtat = etat;
            string couverture = Couverture.AucuneAlerte(etat);
            if (cleAlertes != alertesVues)
            {
                alertesVues = cleAlertes;
                couvertureVue = couverture;
                NotifierNouvelles(alertes);
                RemplirAlertes(alertes);
            }
            else if (couverture != couvertureVue)
            {
                // Liste inchangée, état des collectes changé : le message de la liste vide suit
                couvertureVue = couverture;
                RemplirAlertes(alertesAffichees);
            }
            var detail = Couverture.Detail(etat);
            if (detail != (bandeauCollectes.Tag as string))
            {
                bandeauCollectes.Tag = detail;
                bandeauCollectes.Text = detail;
                bandeauCollectes.ForeColor = Couverture.EnPannes(etat).Count > 0 ? Theme.Jaune : Theme.TexteDim;
                bandeauCollectes.Visible = detail != "";
                AjusterBandeau();
            }

            var blocages = Commun.Lire<List<Blocage>>("blocages.json") ?? new List<Blocage>();
            string cleBlocages = string.Join("|", blocages.Select(b => b.Type + b.Cible));
            if (cleBlocages != blocagesVus)
            {
                blocagesVus = cleBlocages;
                RemplirBlocages(blocages);
            }
            // Incidents non clos (T-4) : compteur de la navigation, rouge pour un risque confirmé (comme la page Incidents)
            var lusIncidents = LuSiChange<List<IncidentSuivi>>("suivi-incidents.json");
            // Présent mais illisible : rien n'est compté et c'est dit (« ? »), jamais 0 en silence (prérelecture de #310, D4)
            incidentsIllisibles = lusIncidents == null && File.Exists(Path.Combine(Commun.Dossier, "suivi-incidents.json"));
            var incidents = lusIncidents ?? new List<IncidentSuivi>();
            incidentsOuverts = incidents.Count(i => i != null && i.Etat != "Clos");
            incidentsCritiques = incidents.Count(i => i != null && VueIncidents.RisqueConfirme(i));
            navIncidents.Badge = incidentsOuverts;
            navIncidents.CouleurBadge = incidentsCritiques > 0 ? Theme.Rouge : Theme.Jaune;
            navIncidents.TexteBadge = incidentsIllisibles ? "?" : null;
            // Panneau « Protections » de la coquille (T-18) : fichiers d'état publiés par le service, relus quand ils changent
            protectionsCourantes = new EntreesProtections
            {
                Etat = etat, Config = configLue, ConfigIllisible = configIllisible, Baseline = bl,
                Maj = LuSiChange<EtatMaj>("maj.json"), Filtrage = LuSiChange<EtatFiltrage>("filtrage-etat.json"), Ids = LuSiChange<EtatIds>("ids.json"),
                Remontee = LuSiChange<EtatRemontee>("notifications.json"), Apprentissage = LuSiChange<EtatApprentissage>("apprentissage.json"),
                Maintenant = DateTime.Now
            };
            // Coquille du pilote (U2) : mêmes faits que l'en-tête, publiés après chaque rafraîchissement
            // Textes neutralisés (Canal.Visible) : noms de programmes et d'outils venus du service (relecture de #134, D1)
            pointsCourants = entete.Pastilles.Select(PointDe).ToList();
            var change = Change;
            if (change != null) change();
        }

        // ------------------------------------------------------------ source d'état de la coquille du pilote (U2)

        List<PointEtat> pointsCourants = new List<PointEtat>();
        public event Action Change;
        public List<PointEtat> Points() { return pointsCourants; }

        // Panneau « Protections » et comptes de la Vue d'ensemble (T-18, T-4) : lecture seule des fichiers du service, relus
        // seulement quand leur date change
        Config configLue;
        EntreesProtections protectionsCourantes;
        int incidentsOuverts, incidentsCritiques;
        bool incidentsIllisibles;
        readonly Dictionary<string, DateTime> datesLues = new Dictionary<string, DateTime>();
        readonly Dictionary<string, object> fichiersLus = new Dictionary<string, object>();
        T LuSiChange<T>(string nom) where T : class
        {
            DateTime d = DateFichier(nom), vu;
            if (!datesLues.TryGetValue(nom, out vu) || vu != d)
            {
                // Absent ou illisible : relu au prochain rafraîchissement, jamais gardé jusqu'à la prochaine écriture du service
                var x = Commun.Lire<T>(nom);
                fichiersLus[nom] = x;
                if (x != null) datesLues[nom] = d; else datesLues.Remove(nom);
            }
            object o;
            return fichiersLus.TryGetValue(nom, out o) ? o as T : null;
        }
        public EntreesProtections Protections() { return protectionsCourantes; }
        // Alertes non lues comptées comme le compteur de la page Alertes (même liste, même dernière lecture)
        public ComptesVue Comptes()
        {
            var a = alertesAffichees ?? new List<Alerte>();
            var pc = protectionsCourantes;
            string majDepuis = "";
            bool majEchec = pc != null && VueEnsembleFluent.MajEnEchec(pc.Maj, pc.Etat, DateTime.Now, out majDepuis);
            return new ComptesVue
            {
                MajEnEchec = majEchec, MajDepuis = majDepuis,
                AlertesNonLues = a.Count(x => x != null && VueAlertesFluent.NonLue(x, derniereLue)),
                AlertesCritiquesNonLues = a.Count(x => x != null && x.Niveau == "Critique" && VueAlertesFluent.NonLue(x, derniereLue)),
                IncidentsOuverts = incidentsOuverts, IncidentsCritiques = incidentsCritiques, IncidentsIllisibles = incidentsIllisibles
            };
        }
        int santeService = 2;
        public int SanteService() { return santeService; }
        // État du service pour le pied de la coquille : 2 arrêté ou non installé, 1 état illisible ou ancien, 0 en ligne
        internal static int Sante(ServiceControllerStatus? s, Etat etat, DateTime maintenant)
        {
            return s != ServiceControllerStatus.Running ? 2 : etat == null || VueSante.EtatAncien(etat, maintenant) ? 1 : 0;
        }
        // Fait de l'en-tête publié à la coquille : texte neutralisé, gravité, « sain » seulement pour une pastille verte
        internal static PointEtat PointDe(Entete.Pastille p)
        {
            return new PointEtat { Texte = VueEnsembleFluent.Affichable(p.Texte), Gravite = Entete.Gravite(p.Couleur), Sain = p.Couleur == Theme.Vert };
        }
        public string Statut() { return Canal.Visible(statut.Text); }
        public string TextePanique() { return VueEnsembleFluent.Affichable(btnPanique.Text); }
        public bool PaniqueActive() { return paniqueActive; }
        // Même chemin que le bouton d'aujourd'hui : portée dite avant d'agir, confirmation, commande au service
        public void DemanderPanique() { Panique(); }
        // ------------------------------------------------------------ source de la page Alertes de la coquille (U2b)

        public List<Alerte> Alertes() { return alertesAffichees; }
        public string AucuneAlerte() { return VueEnsembleFluent.Lignes(Couverture.AucuneAlerte(dernierEtat)); }
        public bool CollectesEnAlarme() { return Couverture.Alarme(dernierEtat); }
        public string Collectes() { return VueEnsembleFluent.Lignes(Couverture.Detail(dernierEtat)); }
        public string AlertesNonEcrites() { return VueSante.TexteAlertesNonEcrites(dernierEtat); }
        public string DerniereLue() { return derniereLue; }
        public void MarquerAlertesLues() { MarquerLues(true); }
        // Mêmes méthodes, mêmes questions que le menu de la liste d'aujourd'hui
        public void AgirAlerte(Alerte a, string action)
        {
            if (a == null) return;
            switch (action)
            {
                case "bloquer": BloquerSur(a); break;
                case "exception": ExceptionSur(a); break;
                case "emplacement": EmplacementDe(a.Chemin); break;
                case "isolerProgramme": case "suspendre": case "tuerChaine": case "quarantaine": AgirSur(a, action); break;
            }
        }

        // ------------------------------------------------------------ actions des pages Connexions et Chaînes de la coquille (U4a)
        // Mêmes méthodes, mêmes contrôles, mêmes questions que les menus des listes d'aujourd'hui
        public void AgirElement(object element, string action)
        {
            // Seules les réponses que la question d'AgirSur sait dire ; aucune autre commande ne part d'ici
            var permises = new[] { "tuer", "tuerChaine", "suspendre", "reprendre", "quarantaine", "isolerProgramme" };
            if ((element is FluxInfo || element is NoeudChaine) && permises.Contains(action)) AgirSur(element, action);
            // Entrée de démarrage (U6a) : la seule action du menu d'aujourd'hui, la quarantaine de la cible
            else if (element is EntreeDemarrage && action == "quarantaine") AgirSur(element, action);
        }
        public void BloquerConnexion(FluxInfo f, bool ipSeulement) { if (f != null) Bloquer(f.Processus, f.Ip, ipSeulement ? null : f.NomDns); }
        public void OuvrirEmplacement(string chemin) { EmplacementDe(chemin); }

        public Dictionary<string, PointEtat> Badges()
        {
            var r = new Dictionary<string, PointEtat>();
            foreach (var b in navigation)
            {
                string t = b.TexteBadge ?? (b.Badge > 0 ? (b.Badge > 999 ? "999+" : b.Badge.ToString()) : null);
                if (t != null) r[b.Cle] = new PointEtat { Texte = t, Gravite = Entete.Gravite(b.CouleurBadge) };
            }
            return r;
        }

        static string Traduire(ServiceControllerStatus s)
        {
            switch (s)
            {
                case ServiceControllerStatus.Running: return "en marche";
                case ServiceControllerStatus.Stopped: return "arrêté";
                case ServiceControllerStatus.StartPending: return "démarrage…";
                case ServiceControllerStatus.StopPending: return "arrêt…";
                default: return s.ToString();
            }
        }

        static DateTime DateFichier(string nom)
        {
            try { return File.GetLastWriteTime(Path.Combine(Commun.Dossier, nom)); } catch { return DateTime.MinValue; }
        }

        static void Colorer(ListViewItem item, Color fond, Color texte, bool gras)
        {
            item.BackColor = fond;
            item.ForeColor = texte;
            if (gras) item.Font = Theme.MonoGras;
        }

        void RemplirFlux(List<FluxInfo> flux)
        {
            string selection = lvFlux.SelectedItems.Count > 0 ? ((FluxInfo)lvFlux.SelectedItems[0].Tag).Cle : null;
            int haut = lvFlux.TopItem != null ? lvFlux.TopItem.Index : 0;
            lvFlux.BeginUpdate();
            lvFlux.Items.Clear();
            foreach (var f in flux)
            {
                // Noms, destinations, signataires et lignes de commande : un programme peut y avoir mis ce qu'il veut. Affichage
                // neutralisé (U4a, comme Détection et Événements) ; « Copier » rend la valeur d'origine échappée (S139-01)
                var brutes = new[]
                {
                    f.Score.ToString(), f.Processus, f.Parent ?? "", f.Pid.ToString(), f.NomDns != null ? f.NomDns + "  (" + f.Ip + ")" : f.Ip,
                    f.Port.ToString(), f.Signataire, f.PremiereVue, f.Raisons
                };
                var item = new ListViewItem(brutes.Select(v => Canal.Visible(v ?? "")).ToArray())
                    { Tag = f, ToolTipText = Canal.Visible(f.Chemin) + (string.IsNullOrEmpty(f.LigneCommande) ? "" : "\n" + Canal.Visible(f.LigneCommande))
                                            + (string.IsNullOrEmpty(f.Origine) ? "" : "\n" + Canal.Visible(f.Origine)) };
                for (int k = 0; k < brutes.Length; k++) item.SubItems[k].Tag = Canal.Echappe(brutes[k]);
                if (f.Raisons.Contains("MENACE")) Colorer(item, Theme.FondCritique, Theme.Rouge, true);
                else if (f.Raisons.Contains("BLOQUÉ")) item.ForeColor = Theme.TexteDim;
                else if (f.Score >= Commun.SeuilAlerte) Colorer(item, Theme.FondAlerte, Theme.Texte, false);
                else if (f.Score >= 1) Colorer(item, Theme.FondAttention, Theme.Texte, false);
                lvFlux.Items.Add(item);
                if (f.Cle == selection) item.Selected = true;
            }
            lvFlux.EndUpdate();
            if (haut > 0 && haut < lvFlux.Items.Count) lvFlux.TopItem = lvFlux.Items[haut];
            navFlux.Badge = flux.Count;
        }

        void RemplirAlertes(List<Alerte> alertes)
        {
            alertesAffichees = alertes;
            lvAlertes.BeginUpdate();
            lvAlertes.Items.Clear();
            if (alertes.Count == 0)
            {
                // « Aucune alerte » seul seulement si chaque détection a sa collecte ; sinon, lesquelles sont muettes. La
                // ligne reste courte (la colonne la couperait) ; le message entier va dans le panneau de détail
                string message = Couverture.AucuneAlerte(dernierEtat);
                var vide = new ListViewItem(new[] { "", "", "", "", "", Couverture.LigneVide(dernierEtat), "" }) { ToolTipText = message };
                vide.ForeColor = Couverture.Alarme(dernierEtat) ? Theme.Jaune : Theme.TexteDim;
                lvAlertes.Items.Add(vide);
                detailAlerte.Text = message;
            }
            foreach (var a in Enumerable.Reverse(alertes))
            {
                var item = new ListViewItem(new[]
                {
                    a.Heure, L.T(a.Niveau).ToUpperInvariant(), a.Processus, a.Destination, a.Port > 0 ? a.Port.ToString() : "", a.Raisons, a.Chemin
                }) { Tag = a, ToolTipText = a.Raisons };
                bool nonLue = string.CompareOrdinal(a.Heure, derniereLue) > 0;
                if (a.Niveau == "Critique") Colorer(item, Theme.FondCritique, Theme.Rouge, nonLue);
                else if (a.Niveau == "Alerte") Colorer(item, Theme.FondAlerte, Theme.Texte, nonLue);
                else Colorer(item, Theme.Panneau, Theme.TexteDim, nonLue);
                lvAlertes.Items.Add(item);
            }
            lvAlertes.EndUpdate();
            int nonLues = alertes.Count(a => string.CompareOrdinal(a.Heure, derniereLue) > 0);
            navAlertes.Badge = nonLues;
            navAlertes.CouleurBadge = alertes.Any(a => a.Niveau == "Critique" && string.CompareOrdinal(a.Heure, derniereLue) > 0) ? Theme.Rouge : Theme.Magenta;
            icone.Text = TexteIcone(nonLues);
            icone.Icon = nonLues > 0 ? iconeAlerte : iconeNormale;
        }

        void NotifierNouvelles(List<Alerte> alertes)
        {
            if (idsConnus == null) { idsConnus = new HashSet<string>(alertes.Select(a => a.Id)); return; }
            var nouvelles = alertes.Where(a => !idsConnus.Contains(a.Id)).ToList();
            foreach (var a in nouvelles) idsConnus.Add(a.Id);
            var graves = nouvelles.Where(a => a.Niveau == "Alerte" || a.Niveau == "Critique").ToList();
            var t = TexteNotification(graves);
            if (t != null) Notifier(t[0], t[1], graves.Any(a => a.Niveau == "Critique") ? ToolTipIcon.Error : ToolTipIcon.Warning);
        }

        // Titre et texte d'une notification locale, dans la langue de l'interface (constat T-17) ; null sans alerte grave.
        // Processus, destination et raisons viennent du service, en français (docs/architecture/langue.md, étape 2)
        internal static string[] TexteNotification(List<Alerte> graves)
        {
            if (graves == null || graves.Count == 0) return null;
            // La gravité ouvre le titre : l'icône de deR4Tizer ne la porte plus (avant : icône d'erreur ou d'avertissement)
            bool critique = graves.Any(a => a.Niveau == "Critique");
            string niveau = critique ? (L.En ? "Critical" : "Critique") : (L.En ? "Alert" : "Alerte");
            string dp = L.En ? ": " : " : ";
            if (graves.Count == 1) return new[] { niveau + dp + "deR4Tizer" + dp + graves[0].Processus, graves[0].Destination + dp + graves[0].Raisons };
            return new[] { niveau + dp + "deR4Tizer", graves.Count + (L.En ? " new alerts" : " nouvelles alertes") };
        }

        // Bulle de l'icône près de l'horloge
        internal static string TexteIcone(int nonLues)
        {
            if (nonLues <= 0) return "deR4Tizer";
            return L.En ? "deR4Tizer: " + nonLues + " unread alert(s)" : "deR4Tizer : " + nonLues + " alerte(s) non lue(s)";
        }

        // Notification Windows avec l'icône de deR4Tizer (NIIF_USER), envoyée sur la fenêtre et l'identifiant de
        // l'icône de la zone de notification : le clic reste reçu par NotifyIcon (BalloonTipClicked). NotifyIcon
        // ne propose que les icônes système (avertissement, erreur) ; ses champs internes sont stables dans .NET
        // Framework 4.8. À défaut, notification classique avec l'icône système de la gravité (`repli`).
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct DonneesIcone
        {
            public int Taille;
            public IntPtr Fenetre;
            public int Id, Champs, MessageRappel;
            public IntPtr Icone;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string Bulle;
            public int Etat, MasqueEtat;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Texte;
            public int Delai;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string Titre;
            public int Options;
            public Guid Element;
            public IntPtr IconeNotification;
        }

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        static extern bool Shell_NotifyIcon(int message, ref DonneesIcone donnees);

        void Notifier(string titre, string texte, ToolTipIcon repli)
        {
            titre = titre.Length > 63 ? titre.Substring(0, 62) + "…" : titre;
            texte = texte.Length > 255 ? texte.Substring(0, 254) + "…" : texte;
            try
            {
                const System.Reflection.BindingFlags interne = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance;
                var fenetre = typeof(NotifyIcon).GetField("window", interne).GetValue(icone) as NativeWindow;
                var id = (int)typeof(NotifyIcon).GetField("id", interne).GetValue(icone);
                var d = new DonneesIcone
                {
                    Fenetre = fenetre.Handle, Id = id,
                    Champs = 0x10, // NIF_INFO
                    Titre = titre, Texte = texte, Delai = 8000,
                    Options = 0x4 | 0x20, // NIIF_USER | NIIF_LARGE_ICON
                    IconeNotification = iconeNotification.Handle
                };
                d.Taille = Marshal.SizeOf(d);
                if (fenetre.Handle != IntPtr.Zero && Shell_NotifyIcon(1, ref d)) return; // NIM_MODIFY
            }
            catch { }
            icone.ShowBalloonTip(8000, titre, texte, repli);
        }

        // depuisPilote : la page Alertes de la coquille est ouverte (cette fenêtre reste cachée en mode pilote)
        void MarquerLues(bool depuisPilote = false)
        {
            if (!depuisPilote && (!Visible || !pageAlertes.Visible)) return;
            var alertes = Commun.Lire<List<Alerte>>("alertes.json");
            if (alertes == null || alertes.Count == 0) return;
            string max = alertes.Max(a => a.Heure);
            if (string.CompareOrdinal(max, derniereLue) <= 0) return;
            derniereLue = max;
            // Jamais écrit par une interface élevée : ce dossier est contrôlé par les programmes non élevés du compte
            // (jonction, lien) ; en administrateur, la dernière alerte lue reste en mémoire (audit de #151, S151-01)
            if (!Canal.EstAdmin())
                try
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(fichierLecture));
                    File.WriteAllText(fichierLecture, derniereLue);
                }
                catch { }
            RemplirAlertes(alertes);
        }

        void RemplirBlocages(List<Blocage> blocages)
        {
            lvBlocages.BeginUpdate();
            lvBlocages.Items.Clear();
            foreach (var b in blocages)
                // Cible et raison : un nom de domaine ou de programme vu sur le réseau ; neutralisés (U5a)
                lvBlocages.Items.Add(new ListViewItem(new[] { b.Type == "hosts" ? "hosts" : b.Type == "programme" ? "programme isolé" : "pare-feu", Canal.Visible(b.Cible), Canal.Visible(b.Raison), Canal.Visible(b.Date) }) { Tag = b });
            lvBlocages.EndUpdate();
            navBlocages.Badge = blocages.Count;
        }

        void RemplirDemarrage()
        {
            var liste = demarrage.Where(e => !chkMasquerWindows.Checked || !string.IsNullOrEmpty(e.Remarque)
                || !(e.Signataire == "Windows (catalogue)" || (e.Signataire ?? "").StartsWith("Microsoft"))).ToList();
            lvDemarrage.BeginUpdate();
            lvDemarrage.Items.Clear();
            foreach (var e in liste.OrderByDescending(x => x.Remarque != "").ThenBy(x => x.Categorie).ThenBy(x => x.Nom))
            {
                // Nom, commande et cible : choisis par le programme qui s'inscrit au démarrage ; neutralisés (U6a)
                var item = new ListViewItem(new[]
                {
                    Canal.Visible(e.Categorie), Canal.Visible(e.Nom), Canal.Visible(e.Commande), e.Signataire == "" ? "NON SIGNÉ" : Canal.Visible(e.Signataire), Canal.Visible(e.Remarque), Canal.Visible(e.Depuis)
                }) { Tag = e, ToolTipText = Canal.Visible(e.Cible) };
                if (e.Remarque != "") Colorer(item, e.Signataire == "" ? Theme.FondAlerte : Theme.FondAttention, Theme.Texte, false);
                lvDemarrage.Items.Add(item);
            }
            lvDemarrage.EndUpdate();
            navDemarrage.Badge = liste.Count(e => e.Remarque != "");
            navDemarrage.CouleurBadge = Theme.Jaune;
        }

        void RemplirVie(Etat etat)
        {
            lvVie.BeginUpdate();
            lvVie.Items.Clear();

            lvVie.AjouterSection("Caméra et micro — dernier accès de chaque programme (historique de Windows)");
            // Une ligne par programme et par périphérique : l'utilisation en cours, sinon la plus récente
            var usages = (etat.Peripheriques ?? new List<UsagePeripherique>())
                .GroupBy(u => u.Peripherique + "|" + u.Programme.ToLowerInvariant())
                .Select(g => g.OrderByDescending(u => u.EnCours).ThenByDescending(u => u.DernierDebut).First())
                .OrderByDescending(u => u.EnCours).ThenByDescending(u => u.DernierDebut);
            foreach (var u in usages)
            {
                var item = new ListViewItem(new[]
                {
                    Canal.Visible(u.Peripherique) + (u.EnCours ? "  ● EN COURS" : ""), Canal.Visible(u.Programme), Canal.Visible(u.Chemin),
                    u.EnCours ? "depuis " + Canal.Visible(u.DernierDebut) : Canal.Visible(u.DernierDebut) + " → " + Canal.Visible(u.DerniereFin), ""
                }) { Tag = new FluxInfo { Chemin = u.Chemin } };
                if (u.EnCours) Colorer(item, Theme.FondActif, Theme.Rouge, true);
                lvVie.Items.Add(item);
            }

            lvVie.AjouterSection("Prise en main à distance");
            var bureau = new ListViewItem(new[]
            {
                "Bureau à distance (RDP)", "Windows", etat.BureauADistance ? "ACTIVÉ : ce PC accepte les connexions Bureau à distance" : "désactivé", "", ""
            });
            if (etat.BureauADistance) Colorer(bureau, Theme.FondActif, Theme.Rouge, true);
            lvVie.Items.Add(bureau);
            var outils = etat.OutilsDistants ?? new List<OutilDistant>();
            foreach (var o in outils)
            {
                var item = new ListViewItem(new[] { Canal.Visible(o.Nom) + "  ● EN COURS", Canal.Visible(Path.GetFileName(o.Chemin ?? "")), Canal.Visible(o.Chemin), "depuis " + Canal.Visible(o.Depuis), Canal.Visible(o.Signataire) })
                    { Tag = new FluxInfo { Chemin = o.Chemin } };
                Colorer(item, Theme.FondActif, Theme.Rouge, true);
                lvVie.Items.Add(item);
            }
            if (outils.Count == 0)
                lvVie.Items.Add(new ListViewItem(new[] { "Outils connus", "", "aucun en cours (AnyDesk, TeamViewer, RustDesk, ScreenConnect, VNC…)", "", "" })
                    { ForeColor = Theme.TexteDim });

            lvVie.AjouterSection("Ports ouverts sur le réseau — un programme attend des connexions entrantes");
            foreach (var e in etat.Ecoutes ?? new List<Ecoute>())
            {
                var item = new ListViewItem(new[]
                {
                    "Port " + e.Port, Canal.Visible(e.Programme), Canal.Visible(e.Adresse) + ":" + e.Port + "   " + Canal.Visible(e.Chemin), "depuis " + Canal.Visible(e.Depuis), Canal.Visible(e.Signataire)
                }) { Tag = new FluxInfo { Chemin = e.Chemin } };
                if (e.Signataire == "-") Colorer(item, Theme.FondAlerte, Theme.Texte, false);
                lvVie.Items.Add(item);
            }
            lvVie.EndUpdate();
        }

        Exposition exposition;

        void RemplirParefeu(Exposition exp, List<EvenementRegle> regles)
        {
            int haut = lvParefeu.TopItem != null ? lvParefeu.TopItem.Index : 0;
            lvParefeu.BeginUpdate();
            lvParefeu.Items.Clear();

            lvParefeu.AjouterSection("Exposition à Internet");
            if (exp == null)
                lvParefeu.Items.Add(new ListViewItem(new[] { "En attente du service", "", "", "" }) { ForeColor = Theme.TexteDim });
            else
            {
                var bilan = new ListViewItem(new[]
                {
                    // Jamais « aucune exposition » quand un contrôle n'a pas été fait (dossier U5c, constat C1)
                    // Titre et détail selon le verdict du diagnostic (U5c-2) ; ancien service : constat de U5c-0
                    VueParefeuFluent.TitreVerdict(exp),
                    VueParefeuFluent.DetailVerdict(exp),
                    "", Canal.Visible(exp.Base)
                });
                if (exp.Exposee) Colorer(bilan, Theme.FondActif, Theme.Rouge, true); else bilan.ForeColor = VueParefeuFluent.ASurveiller(exp) || !VueParefeuFluent.Complet(exp) ? Theme.Jaune : Theme.TexteDim;
                lvParefeu.Items.Add(bilan);
                foreach (var e in exp.Entrees ?? new List<EntreeExposee>())
                {
                    var item = new ListViewItem(new[]
                    {
                        // Programme et adresse source : neutralisés (U5b)
                        "Entrant " + Canal.Visible(e.Action) + " : port " + e.PortLocal + " (" + Canal.Visible(e.Protocole) + ")",
                        "depuis " + Canal.Visible(e.Source) + "  ·  " + e.Nombre + " paquet(s)", Canal.Visible(e.Programme), Canal.Visible(e.Premiere) + " → " + Canal.Visible(e.Derniere)
                    });
                    Colorer(item, e.Action == "ACCEPTÉ" ? Theme.FondCritique : Theme.FondAlerte, e.Action == "ACCEPTÉ" ? Theme.Rouge : Theme.Texte, e.Action == "ACCEPTÉ");
                    lvParefeu.Items.Add(item);
                }
            }

            lvParefeu.AjouterSection("Changements de règles du pare-feu (les plus récents d'abord)");
            foreach (var r in Enumerable.Reverse(regles).Take(200))
            {
                bool entrantAutorise = r.Sens == "entrant" && (r.Action ?? "").StartsWith("autoriser") && r.Operation != "supprimée";
                var item = new ListViewItem(new[]
                {
                    // Nom de règle, programme visé et auteur : tout programme qui crée une règle les choisit ; neutralisés (U5b)
                    "Règle " + Canal.Visible(r.Operation) + " : " + Canal.Visible(r.Regle),
                    VueParefeuFluent.Description(r),
                    Canal.Visible(VueParefeuFluent.Fichier(r.Auteur)), Canal.Visible(r.Heure)
                }) { ToolTipText = Canal.Visible(r.Auteur) };
                if (r.Operation == "toutes supprimées") Colorer(item, Theme.FondCritique, Theme.Rouge, true);
                else if (entrantAutorise) Colorer(item, Theme.FondAttention, Theme.Texte, false);
                else item.ForeColor = Theme.TexteDim;
                lvParefeu.Items.Add(item);
            }
            if (regles.Count == 0)
                lvParefeu.Items.Add(new ListViewItem(new[] { "Aucun changement de règle depuis l'installation de cette version.", "", "", "" }) { ForeColor = Theme.TexteDim });
            lvParefeu.EndUpdate();
            if (haut > 0 && haut < lvParefeu.Items.Count) lvParefeu.TopItem = lvParefeu.Items[haut];
            navParefeu.TexteBadge = exp != null && exp.Exposee ? "EXPOSÉ" : null;
            navParefeu.CouleurBadge = Theme.Rouge;
            navParefeu.Invalidate();
        }

        void RemplirChaines(List<Chaine> chaines)
        {
            int haut = lvChaines.TopItem != null ? lvChaines.TopItem.Index : 0;
            lvChaines.BeginUpdate();
            lvChaines.Items.Clear();
            foreach (var c in chaines.Where(x => x.Score > 0))
            {
                lvChaines.AjouterSection("score " + c.Score + "  ·  " + Canal.Visible(c.Resume) + "  ·  depuis " + Canal.Visible(c.Depuis));
                foreach (var n in c.Noeuds ?? new List<NoeudChaine>())
                {
                    string retrait = new string(' ', Math.Max(0, n.Profondeur) * 3) + (n.Profondeur > 0 ? "└─ " : "");
                    // Affichage neutralisé (U4a) ; « Copier » rend la valeur d'origine échappée, sans le retrait de l'arbre
                    var brutes = new[] { n.Nom, n.Pid.ToString(), n.Score > 0 ? n.Score.ToString() : "", n.Raisons, n.LigneCommande };
                    var item = new ListViewItem(new[] { retrait + Canal.Visible(n.Nom), brutes[1], brutes[2], Canal.Visible(n.Raisons), Canal.Visible(n.LigneCommande) })
                        { Tag = n, ToolTipText = Canal.Visible(n.Chemin) + (string.IsNullOrEmpty(n.LigneCommande) ? "" : "\n" + Canal.Visible(n.LigneCommande)) };
                    for (int k = 0; k < brutes.Length; k++) item.SubItems[k].Tag = Canal.Echappe(brutes[k]);
                    if (c.Score >= 12 && n.Score > 0) Colorer(item, Theme.FondCritique, Theme.Rouge, true);
                    else if (n.Score >= 3) Colorer(item, Theme.FondAlerte, Theme.Texte, false);
                    else if (n.Score > 0) Colorer(item, Theme.FondAttention, Theme.Texte, false);
                    else item.ForeColor = Theme.TexteDim;
                    lvChaines.Items.Add(item);
                }
            }
            if (lvChaines.Items.Count == 0)
                lvChaines.Items.Add(new ListViewItem(new[] { "Aucune chaîne suspecte en ce moment.", "", "", "", "" }) { ForeColor = Theme.TexteDim });
            lvChaines.EndUpdate();
            if (haut > 0 && haut < lvChaines.Items.Count) lvChaines.TopItem = lvChaines.Items[haut];
            int max = chaines.Count > 0 ? chaines.Max(c => c.Score) : 0;
            navChaines.Badge = chaines.Count(c => c.Score >= 3);
            navChaines.CouleurBadge = max >= 12 ? Theme.Rouge : Theme.Jaune;
        }

        void RemplirBaseline(EtatBaseline b)
        {
            lvBaseline.BeginUpdate();
            lvBaseline.Items.Clear();
            if (b == null || b.Regles == null)
            {
                lvBaseline.Items.Add(new ListViewItem(new[] { "Le service n'a pas encore évalué la baseline (toutes les 10 minutes).", "", "", "", "" }) { ForeColor = Theme.TexteDim });
                lvBaseline.EndUpdate();
                return;
            }
            var noms = new Dictionary<string, string> { { "journalisation", "Journalisation (appliquée automatiquement)" }, { "recommandé", "Recommandé" }, { "renforcé", "Renforcé (peut gêner certains logiciels)" } };
            foreach (var profil in new[] { "journalisation", "recommandé", "renforcé" })
            {
                int score;
                b.Scores.TryGetValue(profil, out score);
                lvBaseline.AjouterSection(noms[profil] + "  ·  " + score + " % conforme");
                foreach (var r in b.Regles.Where(x => x.Profil == profil).OrderBy(x => x.Categorie))
                {
                    // Valeur actuelle lue dans le registre : neutralisée comme le reste (U5b)
                    var item = new ListViewItem(new[] { Canal.Visible(r.Categorie + " : " + r.Titre), Canal.Visible(r.Etat) + (r.Appliquee ? " ✓" : ""), Canal.Visible(r.Actuel), Canal.Visible(r.Attendu), Canal.Visible(r.Compat) })
                        { Tag = r, ToolTipText = Canal.Visible(r.Pourquoi) };
                    if (r.Etat == "conforme") item.ForeColor = Theme.Vert;
                    else if (r.Etat == "non conforme") Colorer(item, profil == "renforcé" ? Theme.Panneau : Theme.FondAttention, Theme.Texte, false);
                    // Posé mais sans effet (Defender n'est pas l'antivirus actif, réglage ignoré) : signalé comme un écart
                    else if (r.Etat == "sans effet") Colorer(item, Theme.FondAttention, Theme.Texte, false);
                    else item.ForeColor = Theme.TexteDim;
                    lvBaseline.Items.Add(item);
                }
            }
            lvBaseline.EndUpdate();
            int rec;
            b.Scores.TryGetValue("recommandé", out rec);
            lblBaseline.Text = "Recommandé : " + rec + " %";
            lblBaseline.ForeColor = rec >= 90 ? Theme.Vert : rec >= 50 ? Theme.Jaune : Theme.Rouge;
            navBaseline.TexteBadge = rec + "%";
            navBaseline.CouleurBadge = rec >= 90 ? Theme.Vert : rec >= 50 ? Theme.Jaune : Theme.Rouge;
            navBaseline.Invalidate();
            if (!string.IsNullOrEmpty(b.Message)) detailBaseline.Text = "Dernière opération : " + Canal.Visible(b.Message);
        }

        void RemplirExtensions(List<Extension> extensions)
        {
            lvExtensions.BeginUpdate();
            lvExtensions.Items.Clear();
            foreach (var e in extensions)
            {
                // Nom, version et permissions : écrits par l'auteur de l'extension ; neutralisés (U6a)
                var item = new ListViewItem(new[] { Canal.Visible(e.Navigateur), Canal.Visible(e.Nom), Canal.Visible(e.Version), Canal.Visible(e.Permissions), Canal.Visible(e.Depuis) }) { Tag = e, ToolTipText = Canal.Visible(e.Id) + "\n" + Canal.Visible(e.Permissions) };
                if (e.Dangereuse) Colorer(item, Theme.FondAttention, Theme.Texte, false);
                lvExtensions.Items.Add(item);
            }
            lvExtensions.EndUpdate();
            navExtensions.Badge = extensions.Count;
            navExtensions.CouleurBadge = Theme.Cyan;
        }

        void RemplirQuarantaine(List<ElementQuarantaine> liste)
        {
            lvQuarantaine.BeginUpdate();
            lvQuarantaine.Items.Clear();
            foreach (var q in Enumerable.Reverse(liste))
                // Chemin d'origine : un programme choisit le nom de son fichier ; neutralisé (U5a)
                lvQuarantaine.Items.Add(new ListViewItem(new[] { Canal.Visible(q.Date), Canal.Visible(q.CheminOrigine), Canal.Visible(q.Raison), (q.Taille / 1024).ToString("N0") + " Ko" }) { Tag = q });
            lvQuarantaine.EndUpdate();
            navQuarantaine.Badge = liste.Count;
        }

        // Hauteur du bandeau d'après son texte, mis à la largeur de la page (lignes longues renvoyées, toute échelle d'affichage)
        void AjusterBandeau()
        {
            var t = bandeauCollectes.Text;
            if (string.IsNullOrEmpty(t)) { bandeauCollectes.Height = 0; return; }
            int largeur = Math.Max(200, bandeauCollectes.Parent == null ? 800 : bandeauCollectes.Parent.ClientSize.Width - bandeauCollectes.Padding.Horizontal);
            var taille = TextRenderer.MeasureText(t, bandeauCollectes.Font, new Size(largeur, 0), TextFormatFlags.WordBreak);
            bandeauCollectes.Height = taille.Height + bandeauCollectes.Padding.Vertical + 4;
        }

        void DetaillerAlerte()
        {
            if (lvAlertes.SelectedItems.Count == 0) return;
            var a = lvAlertes.SelectedItems[0].Tag as Alerte;
            if (a == null) return;
            detailAlerte.Text = (string.IsNullOrEmpty(a.Regle) ? "" : L.T("RÈGLE") + " : " + a.Regle + (string.IsNullOrEmpty(a.Collecte) ? "" : "   (" + L.T("collecte présumée") + " : " + Couverture.Nom(a.Collecte) + ")") + "\n")
                + (string.IsNullOrEmpty(a.Mitre) ? "" : L.T("TECHNIQUE") + " : " + L.Mitre(a.Mitre) + "\n")
                + (string.IsNullOrEmpty(a.Conseil) ? "" : L.T("QUE FAIRE") + " : " + L.T(a.Conseil) + "\n")
                + a.Raisons;
        }

        void DetaillerRegle()
        {
            if (lvBaseline.SelectedItems.Count == 0) return;
            var r = lvBaseline.SelectedItems[0].Tag as EtatRegle;
            if (r == null) return;
            detailBaseline.Text = Canal.Visible(r.Titre) + " : " + Canal.Visible(r.Pourquoi) + (string.IsNullOrEmpty(r.Compat) ? "" : "\nCompatibilité : " + Canal.Visible(r.Compat))
                + (r.Appliquee ? "\nAppliquée par deR4Tizer (réversible)." : "");
        }

        string ReglesSelectionnees()
        {
            return string.Join(",", lvBaseline.SelectedItems.Cast<ListViewItem>().Select(i => i.Tag as EtatRegle).Where(r => r != null).Select(r => r.Id));
        }

        void OperationBaseline(string operation, string cible, string question)
        {
            if (ActionsProtection.Baseline(operation, cible, question)) detailBaseline.Text = "Opération en cours…";
        }

        void ChangerReglage(CheckBox c, string reglage)
        {
            if (majCase || configIllisible) return;
            ActionsProtection.ChangerReglage(reglage, c.Checked);
            configVu = DateTime.MinValue;
            Rafraichir();
        }

        void Panique()
        {
            // Portée, limite IPv6, échéance de relance et retour arrière, dits avant d'agir (PR 6.7b)
            string question = VueReponses.ConfirmationPanique(!paniqueActive);
            if (MessageBox.Show(question, "deR4Tizer : PANIQUE", MessageBoxButtons.YesNo, paniqueActive ? MessageBoxIcon.Question : MessageBoxIcon.Warning) != DialogResult.Yes) return;
            Canal.Executer(new Commande { Action = "panique", Valeur = paniqueActive ? "off" : "on" });
            etatVu = "";
            Rafraichir();
        }

        // Action de réponse sur l'élément sélectionné d'une liste (flux, alerte, nœud de chaîne, entrée de démarrage)
        void Agir(ListView lv, string action)
        {
            if (lv.SelectedItems.Count == 0) return;
            AgirSur(lv.SelectedItems[0].Tag, action);
        }

        // Même action, sur un élément donné (liste d'aujourd'hui ou page de la coquille) : mêmes contrôles, même question
        void AgirSur(object tag, string action)
        {
            int? pid = null;
            string chemin = null, nom = null;
            var f = tag as FluxInfo;
            var a = tag as Alerte;
            var n = tag as NoeudChaine;
            var d = tag as EntreeDemarrage;
            if (f != null) { pid = f.Pid; chemin = f.Chemin; nom = f.Processus; }
            else if (a != null) { pid = a.Pid; chemin = a.Chemin; nom = a.Processus; }
            else if (n != null) { pid = n.Pid; chemin = n.Chemin; nom = n.Nom; }
            else if (d != null) { chemin = d.Cible; nom = d.Nom; }
            bool besoinPid = action == "tuer" || action == "tuerChaine" || action == "suspendre" || action == "reprendre";
            if (besoinPid && (pid == null || pid <= 4)) { MessageBox.Show(L.T("Processus inconnu pour cet élément."), "deR4Tizer"); return; }
            // Processus d'une chaîne dont la fin est publiée : son PID a pu être repris par un autre programme (D-13). Pas
            // « Vivant », faux aussi pour un processus né depuis la dernière liste
            if (besoinPid && n != null && !string.IsNullOrEmpty(n.Fin)) { MessageBox.Show(L.T("Ce processus est terminé : son PID a pu être repris par un autre programme. Rien n'est envoyé."), "deR4Tizer"); return; }
            if (!besoinPid && string.IsNullOrEmpty(chemin)) { MessageBox.Show(L.T("Chemin du programme inconnu pour cet élément."), "deR4Tizer"); return; }
            // Alerte : elle ne garde pas l'heure de création du processus, son PID peut désigner aujourd'hui un autre
            // programme (relecture de #136, remarque 5). Lancé après l'alerte : sûrement un autre, rien n'est envoyé ; sinon
            // les deux heures sont dites dans la question
            string heures = "";
            if (a != null && besoinPid)
            {
                var lancement = PidAlerte.Lancement(Canal.CreationProcessus(pid.Value));
                if (PidAlerte.Posterieur(a.Heure, lancement)) { MessageBox.Show(PidAlerte.Refus(), "deR4Tizer"); return; }
                heures = "\n\n" + PidAlerte.Ligne(a.Heure, lancement);
            }
            // Nom affiché neutralisé (audit de #136) ; la commande garde le nom lu
            string vu = Canal.Visible(nom);
            var libelles = new Dictionary<string, string>
            {
                // Questions traduites (relecture de #143, constat 5)
                { "tuer", string.Format(L.T("Tuer le processus {0} (PID {1}) ?"), vu, pid) + heures },
                { "tuerChaine", string.Format(L.T("Tuer {0} (PID {1}) et tous les processus qu'il a lancés ?"), vu, pid) + heures },
                { "suspendre", string.Format(L.T("Suspendre {0} (PID {1}) ? Il restera figé jusqu'à ce que vous le repreniez ou le tuiez."), vu, pid) + heures },
                { "reprendre", string.Format(L.T("Reprendre {0} (PID {1}) ?"), vu, pid) + heures },
                // Chemin affiché neutralisé (audit de #145, S145-01 : une cible de démarrage est choisie par le programme
                // qui s'inscrit) ; la commande garde le chemin lu
                { "quarantaine", L.T("Arrêter le programme et déplacer le fichier en quarantaine ?") + "\n\n" + Canal.Visible(chemin) },
                { "isolerProgramme", L.T("Couper ce programme du réseau (entrant et sortant) ?") + "\n\n" + Canal.Visible(chemin) }
            };
            if (MessageBox.Show(libelles[action], "deR4Tizer : " + L.T("réponse"), MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            Canal.Executer(new Commande
            {
                Action = action, Cible = besoinPid ? pid.ToString() : chemin, Raison = "action manuelle sur " + nom
            });
            etatVu = "";
            Rafraichir();
        }

        void RemplirMenaces(InfosMenaces infos)
        {
            lvMenaces.BeginUpdate();
            lvMenaces.Items.Clear();
            if (infos != null)
                foreach (var s in infos.Sources ?? new List<SourceMenace>())
                {
                    // Statut : message d'erreur d'un téléchargement, il peut reprendre ce qu'un serveur a répondu ; neutralisé (U5a)
                    var item = new ListViewItem(new[] { Canal.Visible(s.Nom), Canal.Visible(s.Type), Canal.Visible(s.Confiance), s.Entrees.ToString("N0"), Canal.Visible(s.MisAJour), Canal.Visible(s.Licence), Canal.Visible(s.Statut) });
                    if ((s.Statut ?? "").StartsWith("désactivée")) item.ForeColor = Theme.TexteDim;
                    else if (s.Statut != "ok") item.ForeColor = Theme.Rouge;
                    else if (s.Confiance == "haute") item.ForeColor = Theme.Cyan;
                    lvMenaces.Items.Add(item);
                }
            lvMenaces.EndUpdate();
            menacesLues = infos;
            LibelleMenaces();
        }

        InfosMenaces menacesLues;
        bool configIllisible;

        void LibelleMenaces()
        {
            var infos = menacesLues;
            lblMenaces.Text = (infos == null ? "Listes pas encore chargées."
                : string.Format("{0:N0} IP, {1:N0} réseaux et {2:N0} domaines malveillants connus · rechargées le {3}",
                    infos.TotalIp, infos.TotalReseaux, infos.TotalDomaines, Canal.Visible(infos.MisAJour)))
                + (configIllisible ? "\n" + VueMenacesFluent.ConfigIllisible() : "");
        }

        // ------------------------------------------------------------ actions

        void BloquerFlux(bool ipSeulement)
        {
            if (lvFlux.SelectedItems.Count == 0) return;
            var f = (FluxInfo)lvFlux.SelectedItems[0].Tag;
            Bloquer(f.Processus, f.Ip, ipSeulement ? null : f.NomDns);
        }

        void ExceptionAlerte()
        {
            if (lvAlertes.SelectedItems.Count == 0) return;
            // Ligne « Aucune alerte… » : pas d'alerte derrière
            ExceptionSur(lvAlertes.SelectedItems[0].Tag as Alerte);
        }

        void ExceptionSur(Alerte a)
        {
            if (a == null) return;
            if (a.Niveau == "Critique")
            {
                MessageBox.Show(L.En ? "Critical alerts cannot be silenced." : "Une alerte critique ne peut pas être mise en exception.", "deR4Tizer", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            Canal.Executer(new Commande { Action = "exception", Cible = a.Id });
        }

        void BloquerAlerte()
        {
            if (lvAlertes.SelectedItems.Count == 0) return;
            BloquerSur(lvAlertes.SelectedItems[0].Tag as Alerte);
        }

        void BloquerSur(Alerte a)
        {
            if (a == null || (string.IsNullOrEmpty(a.Ip) && string.IsNullOrEmpty(a.NomDns))) return;
            Bloquer(a.Processus, a.Ip, a.NomDns);
        }

        void Bloquer(string processus, string ip, string nomDns)
        {
            // Nom DNS vu sur le réseau, nom de programme choisi par le programme : affichés neutralisés ; la commande garde les
            // valeurs lues. Questions traduites (relecture de #143, constat 5)
            string question = !string.IsNullOrEmpty(nomDns)
                ? string.Format(L.T("Rediriger {0} vers 127.0.0.1 dans le fichier hosts ?"), Canal.Visible(nomDns)) + (ip != null ? "\n" + string.Format(L.T("Les connexions en cours vers {0} seront coupées."), Canal.Visible(ip)) : "")
                : string.Format(L.T("Bloquer au pare-feu toutes les connexions sortantes vers {0} ?"), Canal.Visible(ip)) + "\n\n" + L.T("Attention : une même IP peut servir à plusieurs sites (Cloudflare, Google…). La bloquer peut casser d'autres services.");
            if (MessageBox.Show(question, "deR4Tizer : " + Canal.Visible(processus), MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            Canal.Executer(new Commande { Action = "bloquer", Ip = ip, NomDns = string.IsNullOrEmpty(nomDns) ? null : nomDns, Raison = "flux de " + processus });
            Rafraichir();
        }

        void DebloquerSelection()
        {
            if (lvBlocages.SelectedItems.Count == 0) return;
            ActionsProtection.Debloquer(lvBlocages.SelectedItems[0].Tag as Blocage);
            Rafraichir();
        }

        void ToutDebloquer()
        {
            if (ActionsProtection.ToutDebloquer()) Rafraichir();
        }

        void DemarrerService()
        {
            try
            {
                var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"), "start " + Commun.NomService)
                {
                    Verb = "runas", UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden
                });
                if (p != null) p.WaitForExit();
            }
            catch (Win32Exception) { }
            Rafraichir();
        }

        static void Emplacement(ListView lv)
        {
            if (lv.SelectedItems.Count == 0) return;
            var tag = lv.SelectedItems[0].Tag;
            var f = tag as FluxInfo;
            var a = tag as Alerte;
            var d = tag as EntreeDemarrage;
            var n = tag as NoeudChaine;
            EmplacementDe(f != null ? f.Chemin : a != null ? a.Chemin : d != null ? d.Cible : n != null ? n.Chemin : null);
        }

        // Chemin venu d'une alerte ou d'une connexion : jugé sur la chaîne avant tout accès (File.Exists, l'Explorateur).
        // Un chemin réseau ouvert ici authentifierait l'utilisateur auprès de l'hôte (audit du 2026-11-23, A-5-2)
        static void EmplacementDe(string chemin)
        {
            if (Canal.CheminLocalFixe(chemin) && File.Exists(chemin)) Process.Start(Canal.Explorateur(), "/select,\"" + chemin + "\"");
        }

        static void Copier(ListView lv)
        {
            if (lv.SelectedItems.Count == 0) return;
            var item = lv.SelectedItems[0];
            // Valeur d'origine échappée quand la cellule la garde (Connexions, Chaînes : U4a), sinon le texte affiché, échappé
            // lui aussi : aucune liste ne colle de retour à la ligne dans une console (audit de #140, S140-01)
            Clipboard.SetText(string.Join("\t", item.SubItems.Cast<ListViewItem.ListViewSubItem>().Select(s => s.Tag as string ?? Canal.Echappe(s.Text))));
        }

        static void Ouvrir(string chemin)
        {
            if (File.Exists(chemin) || Directory.Exists(chemin)) Process.Start(Canal.Explorateur(), "\"" + chemin + "\"");
        }
    }

    static class Programme
    {
        // Mode de l'interface (bascule B1, dossier de la bascule) : décision pure, testée par tests\rendu-pilote.ps1.
        // « commande » : assistant élevé, jamais WPF ; « classique » : interface d'avant la refonte (repli gardé jusqu'après
        // la campagne Kali) ; « coquille » : coquille WPF, l'interface par défaut (--fluent reste accepté, sans effet)
        internal static string Mode(string[] args)
        {
            if (args.Length >= 2 && args[0] == "--commande-fichier" && (args.Length == 2 || (args.Length == 4 && args[2] == "--langue"))) return "commande";
            if (Array.IndexOf(args, "--classique") >= 0) return "classique";
            return "coquille";
        }

        // Langue de ce processus (constat T-17), décidée par L.Choisir et nulle part ailleurs. Assistant élevé : langue passée
        // par l'interface qui l'a lancé (« --langue fr|en ») ; le fichier de réglage du compte élevé n'est jamais lu. Sans
        // argument (lancement par une version précédente) : config.json, puis culture, comme avant. Sous jeton
        // administrateur (assistant ou interface élevée), langue.txt n'est jamais lu : ce dossier est contrôlé par les
        // programmes non élevés du compte (même règle que l'écriture ; audit de #298, A298-1)
        internal static void ChoisirLangue(string[] args, Config cfg, string cheminReglage, System.Globalization.CultureInfo culture, bool administrateur)
        {
            bool assistant = Mode(args) == "commande";
            string reglage;
            L.En = L.Choisir(assistant && args.Length == 4 ? args[3] : null, assistant || administrateur ? null : L.LireReglage(cheminReglage), cfg != null ? cfg.Langue : null, culture, out reglage);
            L.Reglage = reglage;
        }

        // Vrai dès que l'application WPF tourne : un plantage après ce point n'est pas rattrapé (pas d'attrape-tout, question 6
        // du dossier) ; avant, l'interface classique prend le relais
        static bool piloteDemarre;

        // Seconde instance (B2, dossier de la bascule) : événement de la session, sans aucune donnée ; la première instance
        // se montre comme sur « Ouvrir ». Un événement précréé par un autre programme avec des droits fermés ramène au
        // comportement muet d'avant ; ouvert, il ne permet que de montrer la fenêtre
        const string EvenementMontrer = @"Local\deR4Tizer.Interface.Montrer";

        // Décision pure : une seconde instance ne signale la première que sur un geste de l'utilisateur (menu Démarrer,
        // raccourci, --page) ; jamais la clé Run ni la tâche de relance (--cache, --relance : la fenêtre surgirait toutes
        // les 5 min), ni l'assistant élevé, ni un dossier de test, ni --classique. La page demandée est ignorée (question 5)
        internal static bool SignalerPremiere(string[] args)
        {
            foreach (var a in new[] { "--cache", "--relance", "--commande-fichier", "--dossier", "--classique" })
                if (Array.IndexOf(args, a) >= 0) return false;
            return true;
        }

        // Dossier de données de test (--dossier <chemin>), jamais pour l'assistant élevé : ses arguments sont fixés
        // (« --commande-fichier <fichier> [--langue fr|en] ») et un « --dossier » parmi eux n'est pas une option (audit de
        // #298, A298-2). Jamais non plus sous jeton administrateur : tout programme non élevé peut lancer l'interface élevée
        // (derrière l'invite UAC) avec les arguments de son choix, et elle lirait alors config.json et le reste du dossier
        // en administrateur depuis un chemin choisi par l'appelant ; l'interface élevée garde le dossier de données normal.
        // Sans élévation, chemin sur un disque local fixe seulement, même critère que le fichier de commande et
        // l'emplacement d'un programme (Canal.CheminLocalFixeTexte, A-1-1 et A-5-2), jugé sur le texte avant tout accès
        // disque. Refusé : null, le dossier de données normal est pris (audit de #298, A298-3)
        internal static string DossierDemande(string[] args, bool administrateur, Func<char, bool> lecteurFixe)
        {
            if (Mode(args) == "commande" || administrateur) return null;
            int i = Array.IndexOf(args, "--dossier");
            string dossier = i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
            return Canal.CheminLocalFixeTexte(dossier, lecteurFixe) ? dossier : null;
        }

        // Vrai quand un dossier de données de test est appliqué (DossierDemande) : interface à part (mutex propre, pas
        // d'écoute de la seconde instance). Un « --dossier » refusé donne une instance ordinaire sur le dossier normal
        static bool dossierDeTest;

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("user32.dll")] static extern bool AllowSetForegroundWindow(int pid);

        static void SignalerInstance()
        {
            try
            {
                using (var e = EventWaitHandle.OpenExisting(EvenementMontrer))
                {
                    // La première instance seule pourra passer au premier plan (sinon Windows ne fait que clignoter sa barre) ;
                    // introuvable : aucun droit accordé (audit de #158, S158-02 : jamais ASFW_ANY)
                    int pid = PremiereInstance();
                    if (pid > 0) AllowSetForegroundWindow(pid);
                    e.Set();
                }
            }
            catch { }
        }

        // PID de la première instance : même nom, même session, même exécutable, autre PID ; 0 si introuvable
        static int PremiereInstance()
        {
            try
            {
                using (var moi = Process.GetCurrentProcess())
                {
                    string chemin = moi.MainModule.FileName;
                    foreach (var p in Process.GetProcessesByName(moi.ProcessName))
                        using (p)
                        {
                            try
                            {
                                if (p.Id != moi.Id && p.SessionId == moi.SessionId && string.Equals(p.MainModule.FileName, chemin, StringComparison.OrdinalIgnoreCase))
                                    return p.Id;
                            }
                            catch { }
                        }
                }
            }
            catch { }
            return 0;
        }

        // Première instance : attend le signal sur un fil d'arrière-plan et montre la fenêtre sur le fil de l'interface
        static void Ecouter(Fenetre f)
        {
            EventWaitHandle e;
            bool cree;
            try { e = new EventWaitHandle(false, EventResetMode.AutoReset, EvenementMontrer, out cree); }
            catch { return; }
            // Événement déjà là (précréé par un autre programme, peut-être en réinitialisation manuelle et laissé signalé) :
            // pas d'écoute, comportement muet d'avant (audit de #158, S158-01)
            if (!cree) { e.Dispose(); return; }
            var fil = new Thread(() =>
            {
                while (true)
                {
                    e.WaitOne();
                    try { if (f.IsDisposed) { e.Dispose(); return; } f.BeginInvoke((Action)f.MontrerDemande); } catch { if (f.IsDisposed) { e.Dispose(); return; } }
                    // Au plus quelques signaux par seconde, quoi qu'il arrive
                    Thread.Sleep(300);
                }
            }) { IsBackground = true, Name = "deR4Tizer.Montrer" };
            fil.Start();
        }

        // Pilote WPF (U1) dans une méthode à part, jamais intégrée à Main : les assemblys WPF ne sont chargées que si la
        // coquille est lancée, jamais pour l'assistant élevé (--commande-fichier) ni pour --classique (docs/roadmap/interface.md)
        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        static int LancerPilote(bool cache)
        {
            var ancienne = new Fenetre(true);
            try { return LancerCoquille(ancienne, cache); }
            catch { if (!piloteDemarre) ancienne.Liberer(); throw; }
        }

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        static int LancerCoquille(Fenetre ancienne, bool cache)
        {
            var poignee = ancienne.Handle;
            // Rendu logiciel : sur la VM de test (Hyper-V, carte sans pilote 3D), le rendu matériel de WPF n'affichait rien
            // (fenêtre blanche, seules les pages WinForms hébergées visibles), alors que le rendu logiciel est juste. Postes
            // virtuels, bureau à distance et pilotes graphiques douteux sont courants chez les petites structures ; une
            // interface de cette taille n'a pas besoin du GPU
            System.Windows.Media.RenderOptions.ProcessRenderMode = System.Windows.Interop.RenderMode.SoftwareOnly;
            // Fermer la coquille la cache dans la zone de notification, comme l'interface d'aujourd'hui ; seul « Quitter » (icône
            // de notification : la fenêtre cachée se ferme) arrête le pilote (audit de #133)
            var app = new System.Windows.Application { ShutdownMode = System.Windows.ShutdownMode.OnExplicitShutdown };
            // Démarrage caché (--cache : clé Run, tâche de relance) : aucune fenêtre ; la coquille n'est construite qu'au premier
            // geste (« Ouvrir », double-clic, clic sur une notification), qui la montre sur la page demandée (dossier de la
            // bascule, constat 2). Sinon elle s'ouvre tout de suite
            Coquille coquille = null;
            Coquille.OuvertureDifferee = cache;
            Func<Coquille> obtenir = () => coquille ?? (coquille = new Coquille(ancienne));
            // Premier geste après un démarrage caché : si la coquille ne se construit pas, l'interface classique (la fenêtre
            // cachée, déjà là) prend le relais pour toute la suite de la session et le signale (relecture de #156, constat 2)
            ancienne.Rattacher(cle =>
            {
                try { obtenir(); }
                catch (Exception e)
                {
                    ancienne.Rattacher(null);
                    ancienne.MontrerClassique();
                    ancienne.Signaler((L.En ? "The new interface could not start; the classic interface is shown instead. " : "La nouvelle interface n'a pas pu démarrer ; l'interface classique la remplace. ") + Canal.Visible(e.GetType().Name));
                    return;
                }
                ancienne.RejouerPilote(cle);
            });
            ancienne.FormClosed += (s, e) => { if (coquille != null) coquille.Quitter(); app.Shutdown(); };
            ancienne.FinSession = ancienne.QuitterTout;
            if (!cache) obtenir().Show();
            // Écoute de la seconde instance posée seulement une fois la coquille prête à tourner : en cas de repli, aucun fil ne
            // reste sur la fenêtre libérée (relecture de #158, R32)
            if (!dossierDeTest) Ecouter(ancienne);
            piloteDemarre = true;
            app.Run();
            ancienne.Dispose();
            return 0;
        }

        [STAThread]
        static int Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            string dossierDemande = DossierDemande(args, Canal.EstAdmin(), Canal.LecteurFixe);
            if (dossierDemande != null) Commun.Dossier = dossierDemande;
            dossierDeTest = dossierDemande != null;

            var cfg = Commun.Lire<Config>("config.json");
            // Chemin de langue.txt calculé seulement hors administrateur et hors assistant, seuls cas où il est lu (audit de #307)
            ChoisirLangue(args, cfg, Canal.EstAdmin() || Mode(args) == "commande" ? null : L.CheminReglage(), System.Globalization.CultureInfo.CurrentUICulture, Canal.EstAdmin());

            // Finition : les nombres et dates affichés suivent la langue de l'interface (« 1 851 » en français, pas
            // « 1,851 »). Les horodatages stockés gardent leurs séparateurs (format numérique, identiques en fr-FR/en-US).
            try
            {
                var culture = System.Globalization.CultureInfo.GetCultureInfo(L.En ? "en-US" : "fr-FR");
                System.Threading.Thread.CurrentThread.CurrentCulture = culture;
                System.Globalization.CultureInfo.DefaultThreadCurrentCulture = culture;
            }
            catch { }

            // Mode « assistant » : lancé en administrateur par l'interface pour transmettre une commande au service.
            // Il lit la commande dans le fichier et montre en clair ce qu'il va faire avant de l'envoyer. Il n'efface
            // rien (l'interface qui l'a lancé efface le fichier) et ne lit qu'un fichier de commande de deR4Tizer :
            // sinon n'importe quel programme pouvait, derrière l'invite UAC, faire effacer en administrateur un fichier
            // de son choix (audit, AUD6-01).
            if (Mode(args) == "commande")
            {
                Commande c;
                try
                {
                    if (!Canal.FichierDeCommande(args[1])) throw new InvalidOperationException(L.En ? "Not a deR4Tizer command file." : "Ce n'est pas un fichier de commande de deR4Tizer.");
                    c = Commun.Json().Deserialize<Commande>(File.ReadAllText(args[1], Encoding.UTF8));
                }
                catch (Exception e) { MessageBox.Show(e.Message, "deR4Tizer", MessageBoxButtons.OK, MessageBoxIcon.Error); return 1; }
                if (c == null) return 1;
                // Valeurs par défaut de Windows (R-5) : l'aperçu ne pose rien ; la liste lue est confirmée avant d'être appliquée
                if (Canal.EstApercuDefauts(c)) return Canal.DefautsWindows();
                // Confirmation jamais tronquée : trop longue (plus de 4000 caractères ou 40 lignes), ou impossible à
                // produire, la commande est refusée sans rien envoyer (relecture de #60 : une troncature cachait la suite)
                string texte;
                try { Canal.PreparerIdentite(c); texte = Canal.Decrire(c); }
                catch (Exception e) { MessageBox.Show((L.En ? "Command refused: " : "Commande refusée : ") + e.Message, "deR4Tizer", MessageBoxButtons.OK, MessageBoxIcon.Error); return 1; }
                if (texte.Length > 4000 || texte.Split('\n').Length > 40)
                {
                    MessageBox.Show(L.En ? "Command refused: its confirmation would be too long to be read in full." : "Commande refusée : sa confirmation serait trop longue pour être lue en entier.", "deR4Tizer", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return 1;
                }
                using (var fenetre = Canal.FenetreConfirmation(Canal.TitreConfirmation(c, L.En), texte, L.En, Canal.Affaiblit(c)))
                    if (fenetre.ShowDialog() != DialogResult.Yes) return 1;
                var r = Canal.Envoyer(c);
                Canal.Afficher(r);
                return r.Ok ? 0 : 1;
            }

            // Données réservées : ce compte n'est peut-être pas autorisé à les lire. Relance par la tâche planifiée : rien n'est
            // demandé (une invite toutes les 5 min, sans geste de l'utilisateur)
            if ((args.Length == 0 || args.Contains("--cache") || args.Contains("--page")) && !args.Contains("--relance"))
            {
                bool refuse = false;
                try { Directory.GetFiles(Commun.Dossier); } catch (UnauthorizedAccessException) { refuse = true; } catch { }
                var autoriser = new Commande { Action = "autoriserLecteur", Valeur = WindowsIdentity.GetCurrent().User.Value };
                // Interface élevée : la confirmation détaillée de Canal tient lieu de question (relecture de #153, R14)
                if (refuse && (Canal.ConfirmeraLui(autoriser) || MessageBox.Show(L.En
                        ? "deR4Tizer data (events, sessions, alerts) is restricted to administrators and authorised accounts.\n\nAuthorise this account (" + Environment.UserName + ") to read it? An administrator password will be asked."
                        : "Les données de deR4Tizer (événements, sessions, alertes) sont réservées aux administrateurs et aux comptes autorisés.\n\nAutoriser ce compte (" + Environment.UserName + ") à les lire ? Le mot de passe d'un administrateur sera demandé.",
                        "deR4Tizer", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes))
                    Canal.Executer(autoriser);
            }

            bool premier;
            // Une seule interface à la fois, sauf pour un dossier de données de test
            using (new Mutex(true, dossierDeTest ? "deR4Tizer.Interface." + Guid.NewGuid() : "deR4Tizer.Interface", out premier))
            {
                // Seconde instance (B2) : signale la première sur un geste de l'utilisateur, puis sort
                if (!premier) { if (SignalerPremiere(args)) SignalerInstance(); return 0; }
                // Bascule (B1) : la coquille WPF est l'interface par défaut ; la fenêtre d'aujourd'hui reste cachée (zone de
                // notification, rafraîchissement, commandes). --classique : l'interface d'avant la refonte
                if (Mode(args) == "classique") { var classique = new Fenetre(args.Contains("--cache")); if (!dossierDeTest) Ecouter(classique); Application.Run(classique); return 0; }
                try { return LancerPilote(args.Contains("--cache")); }
                catch (Exception e)
                {
                    if (piloteDemarre) throw;
                    // WPF ou la coquille n'a pas pu démarrer : l'interface classique prend le relais et le dit
                    var repli = new Fenetre(args.Contains("--cache"));
                    if (!dossierDeTest) Ecouter(repli);
                    repli.Signaler((L.En ? "The new interface could not start; the classic interface is shown instead. " : "La nouvelle interface n'a pas pu démarrer ; l'interface classique la remplace. ") + Canal.Visible(e.GetType().Name));
                    Application.Run(repli);
                }
            }
            return 0;
        }
    }
}

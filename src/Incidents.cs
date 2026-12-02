// Pages Incidents et Santé (phase 4, PR 4.6). L'interface lit suivi-incidents.json, chronologies\, etat.json et notifications.json,
// sans droit nouveau ; les transitions passent par le canal (assistant élevé). Décisions pures dans VueIncidents et VueSante,
// vérifiées par tests\test-incidents-interface.ps1.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace DeR4Tizer
{
    public class ResumeAlerteIncident
    {
        public string Heure { get; set; }
        public string Niveau { get; set; }
        public string Regle { get; set; }
        public string Processus { get; set; }
        public string Chemin { get; set; }
        public string Destination { get; set; }
        public string Raisons { get; set; }
    }

    public class TransitionIncident
    {
        public string Heure { get; set; }
        public string De { get; set; }
        public string Vers { get; set; }
        public string Motif { get; set; }
        public string Auteur { get; set; }
        public string Note { get; set; }
    }

    public class IncidentSuivi
    {
        public string Id { get; set; }
        public string Ouverture { get; set; }
        public string DerniereActiviteUtc { get; set; }
        public string Niveau { get; set; }
        public string Entite { get; set; }
        public List<string> Regles { get; set; }
        public string Etat { get; set; }
        public string MotifCloture { get; set; }
        public string Precedent { get; set; }
        public List<ResumeAlerteIncident> Alertes { get; set; }
        public int NombreAlertes { get; set; }
        public List<TransitionIncident> Transitions { get; set; }
    }

    public class ElementChronologie
    {
        public string Heure { get; set; }
        public string Source { get; set; }
        public string Type { get; set; }
        public string Niveau { get; set; }
        public string Texte { get; set; }
        public bool ParNom { get; set; }
    }

    public class ChronologieIncident
    {
        public string CalculeeUtc { get; set; }
        public List<ElementChronologie> Elements { get; set; }
        public bool Tronquee { get; set; }
        public int SansHeureUtc { get; set; }
        public long PertesSiem { get; set; }
        public bool FenetreSiemIncomplete { get; set; }
    }

    public class EtatRemontee
    {
        public bool NtfyConfigure { get; set; }
        public bool TeamsConfigure { get; set; }
        public bool SmtpMotDePasse { get; set; }
        public long Envoyes { get; set; }
        public string DernierEnvoi { get; set; }
        public string DerniereErreur { get; set; }
        public string EchecDepuis { get; set; }
        public int EnAttente { get; set; }
        public long Abandonnees { get; set; }
        public string DernierBattement { get; set; }
    }

    public static class VueIncidents
    {
        public const int MaxNote = 300;

        static string MotifTexte(string m)
        {
            return m == "Resolu" ? L.T("résolu") : m == "FauxPositif" ? L.T("faux positif") : m == "Accepte" ? L.T("risque accepté") : Canal.Visible(m);
        }

        public static string EtatEnTexte(string etat)
        {
            return etat == "PrisEnCharge" ? L.T("Pris en charge") : etat == "Clos" ? L.T("Clos") : L.T("Ouvert");
        }

        // L'état en texte, jamais la couleur seule
        public static string EtatComplet(IncidentSuivi i)
        {
            string e = EtatEnTexte(i.Etat);
            return i.Etat == "Clos" && !string.IsNullOrEmpty(i.MotifCloture) ? e + " : " + MotifTexte(i.MotifCloture) : e;
        }

        // Mêmes transitions que incidents.rs : le service reste seul juge
        public static bool Permise(string de, string vers)
        {
            de = de ?? "Ouvert";
            return (de == "Ouvert" && (vers == "PrisEnCharge" || vers == "Clos")) || (de == "PrisEnCharge" && vers == "Clos") || (de == "Clos" && vers == "Ouvert");
        }

        // Identifiant utilisable comme nom de fichier, comme validation.rs (le fichier appartient au service, mais rien n'est lu ailleurs)
        public static bool IdentifiantValide(string id)
        {
            return !string.IsNullOrEmpty(id) && id.Length <= 64 && id.All(c => (c < 128 && char.IsLetterOrDigit(c)) || c == '-');
        }

        // Non clos d'abord, puis la dernière activité la plus récente
        public static List<IncidentSuivi> Trier(IEnumerable<IncidentSuivi> l)
        {
            return l.OrderBy(i => i.Etat == "Clos" ? 1 : 0).ThenByDescending(i => i.DerniereActiviteUtc ?? "", StringComparer.Ordinal).ToList();
        }

        // Rouge réservé aux risques confirmés : un constat de santé (SAN-*) est Critique pour partir chez le prestataire, pas par gravité
        public static bool RisqueConfirme(IncidentSuivi i)
        {
            return i.Etat != "Clos" && i.Niveau == "Critique" && (i.Regles ?? new List<string>()).Any(r => !r.StartsWith("SAN-"));
        }

        // Jamais « 0 incident » quand rien ne le prouve (dossier, §4.6). Fichier absent, dossier lisible : aucun incident n'a encore existé. Fichier
        // non lu pour une autre raison : rien n'est conclu. Zéro incident ne vaut rien si des collectes sont en panne, ou si on ne sait pas (null)
        public static string ResumeListe(List<IncidentSuivi> l, bool absent, int? collectesEnPanne)
        {
            if (l == null && !absent) return L.T("Suivi illisible : rien n'est conclu ; dernière liste lue affichée.");
            if (l == null || l.Count == 0)
            {
                if (collectesEnPanne == null) return L.T("Aucun incident enregistré, mais état des collectes illisible : rien n'est conclu.");
                return collectesEnPanne > 0 ? string.Format(L.T("Aucun incident enregistré, mais {0} collecte(s) en panne : des détections ne peuvent pas se déclencher."), collectesEnPanne) : L.T("Aucun incident enregistré.");
            }
            return string.Format(L.T("{0} incident(s), {1} non clos"), l.Count, l.Count(i => i.Etat != "Clos"));
        }

        // Ce résumé appelle-t-il une vérification ?
        public static bool ResumeAVerifier(List<IncidentSuivi> l, bool absent, int? collectesEnPanne)
        {
            if (l == null && !absent) return true;
            return (l == null || l.Count == 0) && collectesEnPanne != 0;
        }

        // Un dossier lisible sans ce fichier veut dire absent ; un refus d'accès, non
        public static bool SuiviAbsent(string dossier)
        {
            try { return Directory.GetFiles(dossier, "suivi-incidents.json").Length == 0; }
            catch (Exception) { return false; }
        }

        public static Commande Transition(string id, string vers, string motif, string note)
        {
            return new Commande { Action = "incident", Cible = id, Valeur = vers, Type = motif ?? "", Raison = note ?? "" };
        }

        // Une note refusée par le service l'est déjà ici (incidents.rs) : rend le texte d'erreur, ou vide
        public static string NoteRefusee(string note)
        {
            if (string.IsNullOrEmpty(note)) return "";
            if (note.Length > MaxNote) return string.Format(L.T("Note de {0} caractères au plus."), MaxNote);
            return note.Any(c => char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format) ? L.T("La note ne doit contenir ni retour à la ligne ni caractère de mise en forme.") : "";
        }

        // Panneau de détails : résumé, alertes, chronologie, transitions. Textes venus des fichiers passés par Canal.Visible : ils
        // décrivent le poste, un programme peut y avoir mis ce qu'il veut
        public static string Detail(IncidentSuivi i, ChronologieIncident c)
        {
            Func<string, string> v = Canal.Visible;
            var s = new StringBuilder();
            s.AppendLine(EtatComplet(i) + " — " + v(L.T(i.Niveau)) + " — " + v(i.Entite));
            s.AppendLine(L.T("Ouvert le") + " " + v(i.Ouverture) + " ; " + L.T("règles") + " : " + string.Join(", ", (i.Regles ?? new List<string>()).Select(v)) + " ; " + L.T("alertes") + " : " + i.NombreAlertes);
            if (!string.IsNullOrEmpty(i.Precedent)) s.AppendLine(L.T("Récidive : incident clos précédent") + " " + v(i.Precedent));
            s.AppendLine();
            s.AppendLine("-- " + L.T("Alertes"));
            foreach (var a in i.Alertes ?? new List<ResumeAlerteIncident>())
                s.AppendLine(v(a.Heure) + "  " + v(L.T(a.Niveau)) + "  " + v(a.Regle) + "  " + v(a.Processus) + "  " + v(a.Destination) + "  " + v(a.Raisons));
            if (i.NombreAlertes > (i.Alertes == null ? 0 : i.Alertes.Count))
                s.AppendLine(string.Format(L.T("(alertes gardées ici : {0} sur {1})"), i.Alertes == null ? 0 : i.Alertes.Count, i.NombreAlertes));
            s.AppendLine();
            s.AppendLine("-- " + L.T("Chronologie"));
            if (c == null) s.AppendLine(L.T("Pas encore calculée, ou illisible."));
            else
            {
                foreach (var e in c.Elements ?? new List<ElementChronologie>())
                    s.AppendLine(v(e.Heure) + "  " + v(e.Source) + "  " + v(e.Texte) + (e.ParNom ? "  " + L.T("[rattaché par le seul nom du fichier]") : ""));
                // Une chronologie incomplète le dit : des étapes peuvent manquer
                if (c.Tronquee) s.AppendLine(L.T("Tronquée : seuls les premiers et les derniers éléments sont gardés."));
                if (c.FenetreSiemIncomplete) s.AppendLine(L.T("Lecture des événements incomplète : des étapes peuvent manquer."));
                if (c.PertesSiem > 0) s.AppendLine(string.Format(L.T("{0} événement(s) perdus depuis le démarrage du service : des étapes peuvent manquer."), c.PertesSiem));
                if (c.SansHeureUtc > 0) s.AppendLine(string.Format(L.T("{0} événement(s) sans heure UTC, non placés."), c.SansHeureUtc));
                s.AppendLine(L.T("Calculée (UTC) :") + " " + v(c.CalculeeUtc));
            }
            s.AppendLine();
            s.AppendLine("-- " + L.T("Transitions"));
            if (i.Transitions == null || i.Transitions.Count == 0) s.AppendLine(L.T("Aucune."));
            foreach (var t in i.Transitions ?? new List<TransitionIncident>())
                s.AppendLine(v(t.Heure) + "  " + EtatEnTexte(t.De) + " → " + EtatEnTexte(t.Vers) + (string.IsNullOrEmpty(t.Motif) ? "" : " (" + MotifTexte(t.Motif) + ")") + "  " + v(t.Auteur) + (string.IsNullOrEmpty(t.Note) ? "" : "  « " + v(t.Note) + " »"));
            return s.ToString();
        }
    }

    public class LigneSante
    {
        public string Sujet { get; set; }
        public string Etat { get; set; }
        public string Date { get; set; }
        public string Detail { get; set; }
        public string Source { get; set; }
        public int Gravite { get; set; }       // 0 normal, 1 à vérifier, 2 risque confirmé
    }

    public static class VueSante
    {
        // Collectes critiques pour SAN-001 : mêmes que sante.rs
        static readonly string[] Critiques = { "JournalDefender", "EtatDefender", "JournalSecurite", "Connexions", "Processus", "ListesMenaces", "Persistance" };
        const int DelaiConstatMinutes = 30;
        const int DelaiEtatAncienMinutes = 2;

        static bool Date(string s, out DateTime d)
        {
            return DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out d);
        }

        static bool DepuisPlusDe(string depuis, int minutes, DateTime maintenant)
        {
            DateTime d;
            return Date(depuis, out d) && (maintenant - d).TotalMinutes > minutes;
        }

        // etat.json trop vieux : le service peut être arrêté, bloqué, ou n'écrit plus ce fichier (audit de #104, S104-14). Illisible vaut ancien
        public static bool EtatAncien(Etat e, DateTime maintenant)
        {
            DateTime d;
            // En valeur absolue : une date future (heure changée) n'est pas fraîche pour autant
            return e != null && (!Date(e.MisAJour, out d) || Math.Abs((maintenant - d).TotalMinutes) > DelaiEtatAncienMinutes);
        }

        // Jamais lue : le service publie Depuis vide pour « Inconnue » : mesuré depuis son démarrage, illisible valant panne
        static bool JamaisLueTropLongtemps(Etat e, EtatCollecte c, DateTime maintenant)
        {
            DateTime d;
            return c.Etat == "Inconnue" && (!Date(e.Demarrage, out d) || (maintenant - d).TotalMinutes > DelaiConstatMinutes);
        }

        static bool EnPanne(Etat e, EtatCollecte c, DateTime maintenant)
        {
            return c != null && (c.Etat == "Indisponible" || JamaisLueTropLongtemps(e, c, maintenant));
        }

        // Comme sante.rs pour SAN-003 : « Inconnue » compte comme indisponible
        static bool VoletAveugle(Etat e, string id, DateTime maintenant)
        {
            return e.Collectes.Any(c => c.Id == id && ((c.Etat == "Indisponible" && DepuisPlusDe(c.Depuis, DelaiConstatMinutes, maintenant)) || JamaisLueTropLongtemps(e, c, maintenant)));
        }

        // Pastille d'en-tête : 0 rien ; 1 à vérifier, en jaune ; 2 rouge, seulement si Defender est aveugle (SAN-003 : journal et état
        // illisibles depuis plus de 30 min). Le rouge est réservé aux risques confirmés
        public static int NiveauPastille(Etat e, DateTime maintenant)
        {
            if (e == null || e.Collectes == null) return 0;
            // Jamais de rouge sur un état ancien : les 30 min auraient passé dans l'interface seule, sans constat du service
            if (!EtatAncien(e, maintenant) && VoletAveugle(e, "JournalDefender", maintenant) && VoletAveugle(e, "EtatDefender", maintenant)) return 2;
            return e.Collectes.Any(c => Critiques.Contains(c.Id) && EnPanne(e, c, maintenant)) ? 1 : 0;
        }

        public static bool LectureBloquee(DateTime debut, DateTime maintenant)
        {
            return (maintenant - debut).TotalSeconds > 30;
        }

        public static string TextePastille(int niveau)
        {
            return niveau == 2 ? L.T("SANTÉ : DEFENDER NON SURVEILLÉ") : niveau == 1 ? L.T("SANTÉ : À VÉRIFIER") : "";
        }

        static string EtatCollecteTexte(string etat)
        {
            return etat == "Active" ? L.T("active") : etat == "Partielle" ? L.T("partielle") : etat == "Indisponible" ? L.T("indisponible")
                : etat == "Desactivee" ? L.T("désactivée") : L.T("pas encore lue");
        }

        // Alertes gardées seulement en mémoire par le service (R-4) : texte du bandeau de la liste des alertes et de la ligne
        // Santé, vide s'il n'y en a pas (ou service plus ancien). Heure venue du service neutralisée ; la cause n'est pas
        // affirmée (le service ne cherche pas le programme qui tient le fichier)
        public static string TexteAlertesNonEcrites(Etat e)
        {
            var n = e == null ? null : e.AlertesNonEcrites;
            if (n == null || n.Nombre <= 0) return "";
            return string.Format(L.T("{0} alerte(s) récente(s) pas encore dans la liste : le fichier des alertes n'a pas pu être écrit depuis {1}, souvent parce qu'un autre programme le tient ouvert. Elles sont gardées par le service et remontées si la remontée est réglée et si leur niveau atteint le niveau minimal de la remontée ; elles apparaîtront ici dès que le fichier sera écrit (nouvel essai toutes les 30 s)."),
                n.Nombre, string.IsNullOrEmpty(n.Depuis) ? "?" : Canal.Visible(n.Depuis));
        }

        // Chaque ligne dit sa source et sa date de vérification
        public static List<LigneSante> Lignes(Etat e, EtatRemontee r, DateTime maintenant)
        {
            Func<string, string> v = Canal.Visible;
            var l = new List<LigneSante>();
            if (e == null)
            {
                l.Add(new LigneSante { Sujet = L.T("Service"), Etat = L.T("état illisible"), Date = "", Detail = L.T("etat.json absent ou illisible : le service est peut-être arrêté."), Source = "etat.json", Gravite = 1 });
                return l;
            }
            bool ancien = EtatAncien(e, maintenant);
            l.Add(new LigneSante
            {
                Sujet = L.T("Service"),
                Etat = ancien ? L.T("état ancien") : L.T("en marche"),
                Date = v(e.MisAJour),
                Detail = (ancien ? L.T("Cet état n'est plus à jour : tout ce qui suit peut être ancien ; service à vérifier.") + " " : "") + L.T("Version") + " " + v(e.Version) + ", " + L.T("démarré le") + " " + v(e.Demarrage),
                Source = "etat.json",
                Gravite = ancien ? 1 : 0
            });
            l.Add(new LigneSante
            {
                Sujet = L.T("Protection du dossier de données"),
                Etat = string.IsNullOrEmpty(e.ProtectionDonnees) ? L.T("vérifiée") : L.T("en échec"),
                Date = v(e.MisAJour),
                Detail = string.IsNullOrEmpty(e.ProtectionDonnees) ? "" : v(e.ProtectionDonnees),
                Source = "etat.json",
                Gravite = string.IsNullOrEmpty(e.ProtectionDonnees) ? 0 : 1
            });
            // Registre des réponses (reponses.json) : code du service, traduit ici (point 1 de la revue de l'auditeur du
            // 2026-11-21). Service plus ancien : champ absent, ligne « non publié »
            string reg = e.RegistreReponses;
            l.Add(new LigneSante
            {
                Sujet = L.T("Registre des réponses"),
                Etat = reg == null ? L.T("non publié") : reg == "" ? L.T("écrit") : reg == "LectureRefusee" ? L.T("lecture refusée")
                    : reg == "ContenuIllisible" ? L.T("contenu illisible") : L.T("en échec"),
                Date = reg == "EcritureEnEchec" && !string.IsNullOrEmpty(e.RegistreReponsesDepuis) ? v(e.RegistreReponsesDepuis) : v(e.MisAJour),
                // Code inconnu (service plus récent) : dit « en échec » sans détail, jamais « écrit »
                Detail = reg == "LectureRefusee"
                    ? L.T("reponses.json n'a pas pu être lu au démarrage : il n'est jamais écrasé, la garde et les échéances tiennent en mémoire seulement et seront perdues au redémarrage du service.")
                    : reg == "ContenuIllisible"
                        ? L.T("reponses.json est mal formé : aucune action automatique (REP-002) et rien n'est enregistré ; retirez ce fichier du dossier de données puis redémarrez le service. Les échéances de la session seront perdues au redémarrage.")
                    : reg == "ProtectionEnEchec"
                        ? L.T("La protection du dossier de données est en échec (voir sa ligne) : reponses.json n'est pas écrit tant qu'elle n'est pas rétablie, les échéances de la session seront perdues au redémarrage.")
                    : reg == "EcritureEnEchec"
                        ? L.T("reponses.json ne peut pas être écrit (nouvel essai toutes les 5 s) : les actions en cours et leurs échéances ne sont pas enregistrées, elles seront perdues au redémarrage si l'écriture ne reprend pas.")
                        : "",
                Source = "etat.json",
                Gravite = string.IsNullOrEmpty(reg) ? 0 : 1
            });
            // Exceptions d'un format d'empreinte précédent (revue de l'auditeur du 2026-11-22, point 2) : jamais perdues en
            // silence ; ligne dite seulement s'il en reste
            if (e.ExceptionsPerimees > 0 || e.ApprisPerimes > 0)
                l.Add(new LigneSante
                {
                    Sujet = L.T("Exceptions"),
                    Etat = L.T("à reposer"),
                    Date = v(e.MisAJour),
                    Detail = string.Join(" ", new[] {
                        e.ExceptionsPerimees > 0 ? string.Format(L.T("{0} exception(s) d'une version précédente ne s'appliquent plus : leurs alertes reparaissent ; reposez celles qui restent justifiées."), e.ExceptionsPerimees) : "",
                        e.ApprisPerimes > 0 ? string.Format(L.T("{0} comportement(s) appris d'une version précédente sont oubliés."), e.ApprisPerimes) : "",
                        L.T("Réglages : « Effacer les exceptions d'une version précédente » retire cette ligne.") }.Where(t => t != "")),
                    Source = "etat.json",
                    Gravite = 1
                });
            // config.json présent mais non chargé au démarrage (audit du 2026-11-23, C-3) : configuration par défaut, fichier
            // jamais réécrit, réglages refusés ; service plus ancien : champ absent, aucune ligne
            if (e.ConfigurationNonChargee)
                l.Add(new LigneSante
                {
                    Sujet = L.T("Configuration"),
                    Etat = L.T("présente mais non chargée"),
                    Date = v(e.MisAJour),
                    Detail = L.T("config.json est présent mais n'a pas pu être chargé au démarrage (illisible, refusé ou mal formé) : le service tourne avec la configuration par défaut, ne réécrit pas le fichier et refuse les réglages (SAN-014). Voir le journal du service, corriger ou retirer config.json, puis redémarrer le service."),
                    Source = "etat.json",
                    Gravite = 1
                });
            // Alertes gardées seulement en mémoire, alertes.json pas écrit (R-4) : même texte que le bandeau de la liste des
            // alertes ; service plus ancien : champ absent, aucune ligne
            string nonEcrites = TexteAlertesNonEcrites(e);
            if (nonEcrites != "")
                l.Add(new LigneSante
                {
                    Sujet = L.T("Liste des alertes"),
                    Etat = L.T("pas à jour"),
                    Date = v(e.AlertesNonEcrites.Depuis),
                    Detail = nonEcrites,
                    Source = "etat.json",
                    Gravite = 1
                });
            // apprentissage.json non chargé au démarrage : les exceptions posées ne survivront pas au redémarrage
            if (e.ApprentissageNonCharge)
                l.Add(new LigneSante
                {
                    Sujet = L.T("Exceptions"),
                    Etat = L.T("en mémoire seulement"),
                    Date = v(e.MisAJour),
                    Detail = L.T("apprentissage.json n'a pas pu être chargé au démarrage (droits, verrou ou contenu mal formé) : il n'est pas réécrit, et les exceptions posées depuis seront perdues au redémarrage du service. Voir le journal du service."),
                    Source = "etat.json",
                    Gravite = 1
                });
            l.Add(new LigneSante
            {
                Sujet = L.T("Interface par session"),
                Etat = L.T("non publié"),
                Date = "",
                Detail = L.T("Le service ne publie pas cet état : une interface absente lève SAN-010 ou SAN-011, dans la page Alertes."),
                Source = L.T("aucune"),
                Gravite = 0
            });
            if (r == null)
                l.Add(new LigneSante { Sujet = L.T("Remontée"), Etat = L.T("état illisible"), Date = "", Detail = L.T("notifications.json absent ou illisible."), Source = "notifications.json", Gravite = 1 });
            else
            {
                // Ce fichier dit quels secrets sont enregistrés, pas quels canaux sont activés : ne pas écrire « active »
                bool configuree = r.NtfyConfigure || r.TeamsConfigure || r.SmtpMotDePasse;
                bool enEchec = !string.IsNullOrEmpty(r.EchecDepuis);
                l.Add(new LigneSante
                {
                    Sujet = L.T("Remontée"),
                    Etat = enEchec ? L.T("en échec") : configuree ? L.T("secrets enregistrés") : L.T("sans secret enregistré"),
                    Date = v(r.DernierEnvoi),
                    Detail = string.Format(L.T("{0} envoi(s), {1} en attente, {2} abandonnée(s)"), r.Envoyes, r.EnAttente, r.Abandonnees)
                        + (enEchec ? " ; " + L.T("échec depuis") + " " + v(r.EchecDepuis) + (string.IsNullOrEmpty(r.DerniereErreur) ? "" : " : " + v(r.DerniereErreur)) : ""),
                    Source = "notifications.json",
                    Gravite = enEchec ? 1 : 0
                });
            }
            foreach (var c in e.Collectes ?? new List<EtatCollecte>())
            {
                bool panne = EnPanne(e, c, maintenant);
                bool partielle = c.Etat == "Partielle";
                l.Add(new LigneSante
                {
                    Sujet = v(Couverture.Nom(c.Id)),
                    Etat = EtatCollecteTexte(c.Etat),
                    Date = string.IsNullOrEmpty(c.DernierSucces) ? "" : L.T("lue le") + " " + v(c.DernierSucces),
                    // La conséquence d'abord : c'est ce qui compte, et la colonne peut couper la fin
                    Detail = string.Join(" ; ", new[] { panne || partielle ? Couverture.Consequence(c.Id) : "", v(c.Raison), string.IsNullOrEmpty(c.Depuis) ? "" : L.T("depuis") + " " + v(c.Depuis) }.Where(x => x != "")),
                    Source = "etat.json",
                    Gravite = panne || partielle ? 1 : 0
                });
            }
            return l;
        }

        // Ligne « Mise à jour » (audit du 2026-11-23, A-3-2 et T-12), d'après le code publié par le service dans maj.json
        // (maj.rs, code_controle), traduit ici : manifeste plus ancien que la version installée (gel possible des mises à
        // jour) et contrôle en échec depuis 24 h ou plus : à vérifier. Code inconnu (service plus récent) : « en échec »,
        // à vérifier, jamais « contrôlée »
        public static LigneSante LigneMaj(EtatMaj m)
        {
            Func<string, string> v = Canal.Visible;
            if (m == null)
                return new LigneSante { Sujet = L.T("Mise à jour"), Etat = L.T("pas encore vérifiée"), Date = "", Detail = L.T("maj.json absent ou illisible : premier contrôle 10 min après le démarrage du service."), Source = "maj.json", Gravite = 0 };
            string c = m.Controle;
            string statut = v(m.Statut);
            var x = new LigneSante { Sujet = L.T("Mise à jour"), Date = v(m.VerifieLe), Source = "maj.json" };
            if (string.IsNullOrEmpty(c)) { x.Etat = L.T("contrôlée"); x.Detail = statut; x.Gravite = 0; }
            else if (c == "ManifesteAncien")
            {
                x.Etat = L.T("manifeste plus ancien");
                x.Detail = string.Format(L.T("Le manifeste publié annonce la version {0}, plus ancienne que la version installée ({1}) : un manifeste remplacé peut geler les mises à jour ; vérifiez la page des versions du projet."), v(m.VersionDisponible), v(m.VersionInstallee));
                x.Gravite = 1;
            }
            else if (c == "EchecRecent")
            {
                x.Etat = L.T("dernier contrôle en échec");
                x.Detail = statut + " ; " + L.T("nouvel essai dans 15 min, puis 1 h, puis chaque jour") + (string.IsNullOrEmpty(m.EchecDepuis) ? "" : " ; " + L.T("échec depuis") + " " + v(m.EchecDepuis));
                x.Gravite = 0;
            }
            else if (c == "EchecProlonge")
            {
                x.Etat = L.T("en échec depuis plus de 24 h");
                x.Detail = (string.IsNullOrEmpty(m.EchecDepuis) ? "" : L.T("échec depuis") + " " + v(m.EchecDepuis) + " ; ") + statut + " ; " + L.T("aucune mise à jour ne peut être vue ni installée tant que le manifeste ne se lit pas.");
                x.Gravite = 1;
            }
            else { x.Etat = L.T("en échec"); x.Detail = statut; x.Gravite = 1; }
            return x;
        }

        // Insère la ligne « Mise à jour » après la ligne « Remontée » (à la fin, sans elle)
        public static void AjouterMaj(List<LigneSante> l, EtatMaj m)
        {
            if (l == null) return;
            int i = l.FindIndex(x => x.Sujet == L.T("Remontée"));
            l.Insert(i < 0 ? l.Count : i + 1, LigneMaj(m));
        }
    }

    // Actions sur un incident, communes à la page d'aujourd'hui et à celle de la coquille (U2c) : même commande, même
    // dialogue, même confirmation élevée (Canal.Executer)
    public static class ActionsIncidents
    {
        public static void Passer(IncidentSuivi i, string vers, string motif, string note)
        {
            if (i == null || !VueIncidents.Permise(i.Etat, vers)) return;
            Canal.Executer(VueIncidents.Transition(i.Id, vers, motif, note));
        }

        // Motif et note de clôture ; faux si l'utilisateur annule. La note est vérifiée comme le service le fera
        public static bool DemanderCloture(IWin32Window proprietaire, out string motif, out string note)
        {
            motif = null; note = null;
            using (var f = new Form { Text = L.T("Clore l'incident"), Icon = Theme.IconeApplication(32), FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterParent, MinimizeBox = false, MaximizeBox = false, ClientSize = new Size(460, 190), BackColor = Theme.Fond, ForeColor = Theme.Texte })
            {
                var motifs = new[] { "Resolu", "FauxPositif", "Accepte" };
                var cb = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Left = 14, Top = 34, Width = 430 };
                cb.Items.AddRange(new object[] { L.T("Résolu"), L.T("Faux positif"), L.T("Risque accepté") });
                cb.SelectedIndex = 0;
                var texte = new TextBox { Left = 14, Top = 88, Width = 430, MaxLength = VueIncidents.MaxNote };
                var ok = new Button { Text = L.T("Continuer"), Left = 268, Top = 146, Width = 84 };
                var annuler = new Button { Text = L.T("Annuler"), Left = 360, Top = 146, Width = 84, DialogResult = DialogResult.Cancel };
                ok.Click += (s, e) =>
                {
                    string refus = VueIncidents.NoteRefusee(texte.Text);
                    if (refus != "") MessageBox.Show(f, refus, "deR4Tizer", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    else f.DialogResult = DialogResult.OK;
                };
                f.Controls.AddRange(new Control[] { new Label { Text = L.T("Motif"), Left = 14, Top = 12, AutoSize = true }, cb, new Label { Text = string.Format(L.T("Note (facultative, {0} caractères au plus)"), VueIncidents.MaxNote), Left = 14, Top = 66, AutoSize = true }, texte, ok, annuler });
                f.AcceptButton = ok; f.CancelButton = annuler;
                if (f.ShowDialog(proprietaire) != DialogResult.OK) return false;
                motif = motifs[cb.SelectedIndex]; note = texte.Text;
                return true;
            }
        }
    }

    class PageIncidents : TableLayoutPanel
    {
        readonly Liste liste = new Liste();
        readonly TextBox detail = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false, BackColor = Theme.Panneau2, ForeColor = Theme.Texte, Font = Theme.Mono, BorderStyle = BorderStyle.None };
        readonly Label resume = new Label { AutoSize = true, ForeColor = Theme.TexteDim, Font = Theme.Petit, Margin = new Padding(12, 8, 0, 0) };
        readonly BoutonNeon btnPrendre = new BoutonNeon("Prendre en charge", Theme.Cyan), btnClore = new BoutonNeon("Clore…", Theme.Cyan), btnRouvrir = new BoutonNeon("Rouvrir", Theme.TexteDim);
        readonly System.Windows.Forms.Timer minuteur = new System.Windows.Forms.Timer { Interval = 15000 };
        int chargement, enCours;
        DateTime debutLecture = DateTime.MinValue;
        readonly HashSet<string> chronologiesEnCours = new HashSet<string>();
        string idAffiche;

        public PageIncidents()
        {
            Dock = DockStyle.Fill; ColumnCount = 1; RowCount = 5; BackColor = Theme.Fond; Padding = new Padding(22, 14, 22, 14);
            RowStyles.Add(new RowStyle(SizeType.AutoSize));
            RowStyles.Add(new RowStyle(SizeType.AutoSize));
            RowStyles.Add(new RowStyle(SizeType.AutoSize));
            RowStyles.Add(new RowStyle(SizeType.Percent, 45));
            RowStyles.Add(new RowStyle(SizeType.Percent, 55));
            Controls.Add(Theme.TitreDePage(L.T("Incidents"), new Padding(0, 0, 0, 4)), 0, 0);
            Controls.Add(new Label { Text = L.T("Alertes regroupées par programme ou destination, à suivre jusqu'à leur clôture. Sélectionnez un incident pour voir ses alertes, sa chronologie et ses transitions."), Font = Theme.Petit, ForeColor = Theme.TexteDim, AutoSize = true, Margin = new Padding(0, 0, 0, 10) }, 0, 1);
            var barre = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, Margin = new Padding(0, 0, 0, 6), BackColor = Theme.Fond };
            barre.Controls.AddRange(new Control[] { btnPrendre, btnClore, btnRouvrir, resume });
            Controls.Add(barre, 0, 2);
            liste.Colonnes("État", 170, "Niveau", 80, "Entité", 340, "Règles", 170, "Alertes", 70, "Dernière activité (UTC)", 170);
            Controls.Add(liste, 0, 3);
            Controls.Add(detail, 0, 4);
            liste.SelectedIndexChanged += (s, e) => Selection();
            btnPrendre.Click += (s, e) => Passer("PrisEnCharge", "", "");
            btnClore.Click += (s, e) => Clore();
            btnRouvrir.Click += (s, e) => Passer("Ouvert", "", "");
            minuteur.Tick += (s, e) => Charger();
            VisibleChanged += (s, e) => { minuteur.Enabled = Visible; if (Visible) Charger(); };
            MajBoutons();
        }

        IncidentSuivi Choisi()
        {
            return liste.SelectedItems.Count == 1 ? liste.SelectedItems[0].Tag as IncidentSuivi : null;
        }

        void MajBoutons()
        {
            var i = Choisi();
            btnPrendre.Enabled = i != null && VueIncidents.Permise(i.Etat, "PrisEnCharge");
            btnClore.Enabled = i != null && VueIncidents.Permise(i.Etat, "Clos");
            btnRouvrir.Enabled = i != null && VueIncidents.Permise(i.Etat, "Ouvert");
        }

        // Lecture hors du fil de l'interface : un fichier verrouillé ne la fige pas
        public void Charger()
        {
            // Une lecture à la fois : un fichier verrouillé n'empile pas un fil par tour (audit de #105, S105-08) ; une lecture bloquée se dit (S105-11)
            if (Interlocked.CompareExchange(ref enCours, 1, 0) != 0)
            {
                if (VueSante.LectureBloquee(debutLecture, DateTime.Now)) { resume.Text = L.T("Lecture bloquée : affichage ancien."); resume.ForeColor = Theme.Jaune; }
                return;
            }
            debutLecture = DateTime.Now;
            int numero = ++chargement;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    var lu = Commun.Lire<List<IncidentSuivi>>("suivi-incidents.json");
                    bool absent = lu == null && VueIncidents.SuiviAbsent(Commun.Dossier);
                    var etat = Commun.Lire<Etat>("etat.json");
                    int? pannes = etat == null ? (int?)null : Couverture.EnPannes(etat).Count;
                    if (!IsHandleCreated) return;
                    try { BeginInvoke((Action)(() => { if (numero == chargement) Afficher(lu, absent, pannes); })); } catch (InvalidOperationException) { }
                }
                finally { Interlocked.Exchange(ref enCours, 0); }
            });
        }

        void Afficher(List<IncidentSuivi> lu, bool absent, int? collectesEnPanne)
        {
            resume.Text = VueIncidents.ResumeListe(lu, absent, collectesEnPanne);
            resume.ForeColor = VueIncidents.ResumeAVerifier(lu, absent, collectesEnPanne) ? Theme.Jaune : Theme.TexteDim;
            // Illisible : la dernière liste reste affichée, plutôt qu'un vide qui rassure
            if (lu == null && !absent) { MajBoutons(); return; }
            var l = VueIncidents.Trier(lu ?? new List<IncidentSuivi>());
            var avant = Choisi();
            string idAvant = avant == null ? null : avant.Id;
            int indice = liste.TopItem == null ? 0 : liste.TopItem.Index;
            liste.BeginUpdate();
            liste.Items.Clear();
            foreach (var i in l)
            {
                var it = new ListViewItem(new[] { VueIncidents.EtatComplet(i), Canal.Visible(L.T(i.Niveau)), Canal.Visible(i.Entite), string.Join(", ", (i.Regles ?? new List<string>()).Select(Canal.Visible)), i.NombreAlertes.ToString(), Canal.Visible(i.DerniereActiviteUtc) }) { Tag = i };
                it.ForeColor = i.Etat == "Clos" ? Theme.TexteDim : VueIncidents.RisqueConfirme(i) ? Theme.Rouge : i.Niveau == "Critique" ? Theme.Jaune : Theme.Texte;
                liste.Items.Add(it);
                if (i.Id == idAvant) it.Selected = true;
            }
            liste.EndUpdate();
            if (indice > 0 && indice < liste.Items.Count) liste.TopItem = liste.Items[indice];
            Selection();
        }

        void Selection()
        {
            MajBoutons();
            var i = Choisi();
            if (i == null) { detail.Text = L.T("Sélectionnez un incident."); return; }
            string id = i.Id;
            // Autre incident : son résumé tout de suite, sans sa chronologie, qui peut rester bloquée ; jamais le détail du précédent
            if (id != idAffiche) { idAffiche = id; detail.Text = VueIncidents.Detail(i, null); }
            // Un seul calcul en cours par incident : une chronologie verrouillée n'empile pas un fil par tour (S105-13)
            lock (chronologiesEnCours) { if (!chronologiesEnCours.Add(id)) return; }
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    ChronologieIncident c = VueIncidents.IdentifiantValide(id) ? Commun.Lire<ChronologieIncident>(Path.Combine("chronologies", id + ".json")) : null;
                    string texte = VueIncidents.Detail(i, c);
                    if (!IsHandleCreated) return;
                    try { BeginInvoke((Action)(() => { var ch = Choisi(); if (ch != null && ch.Id == id && detail.Text != texte) detail.Text = texte; })); } catch (InvalidOperationException) { }
                }
                finally { lock (chronologiesEnCours) chronologiesEnCours.Remove(id); }
            });
        }

        void Passer(string vers, string motif, string note)
        {
            ActionsIncidents.Passer(Choisi(), vers, motif, note);
            Charger();
        }

        void Clore()
        {
            string motif, note;
            if (ActionsIncidents.DemanderCloture(this, out motif, out note)) Passer("Clos", motif, note);
        }
    }

    class PageSante : TableLayoutPanel
    {
        readonly Liste liste = new Liste();
        readonly Label resume = new Label { AutoSize = true, ForeColor = Theme.TexteDim, Font = Theme.Petit, Margin = new Padding(0, 0, 0, 8) };
        // Le détail en entier : la colonne coupe les longues lignes
        readonly TextBox detail = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BackColor = Theme.Panneau2, ForeColor = Theme.Texte, Font = Theme.Mono, BorderStyle = BorderStyle.None };
        readonly System.Windows.Forms.Timer minuteur = new System.Windows.Forms.Timer { Interval = 15000 };
        int chargement, enCours;
        DateTime debutLecture = DateTime.MinValue;

        public PageSante()
        {
            Dock = DockStyle.Fill; ColumnCount = 1; RowCount = 5; BackColor = Theme.Fond; Padding = new Padding(22, 14, 22, 14);
            RowStyles.Add(new RowStyle(SizeType.AutoSize));
            RowStyles.Add(new RowStyle(SizeType.AutoSize));
            RowStyles.Add(new RowStyle(SizeType.AutoSize));
            RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            RowStyles.Add(new RowStyle(SizeType.Absolute, 90));
            Controls.Add(Theme.TitreDePage(L.T("Santé"), new Padding(0, 0, 0, 4)), 0, 0);
            Controls.Add(new Label { Text = L.T("Ce que deR4Tizer voit réellement : une collecte indisponible, c'est une détection qui ne peut pas se déclencher. Chaque ligne dit sa source et sa date."), Font = Theme.Petit, ForeColor = Theme.TexteDim, AutoSize = true, Margin = new Padding(0, 0, 0, 10) }, 0, 1);
            Controls.Add(resume, 0, 2);
            liste.Colonnes("Sujet", 240, "État", 130, "Vérifié", 240, "Détail", 400, "Source", 130);
            Controls.Add(liste, 0, 3);
            Controls.Add(detail, 0, 4);
            liste.SelectedIndexChanged += (s, e) => { detail.Text = liste.SelectedItems.Count == 1 ? liste.SelectedItems[0].SubItems[0].Text + " : " + liste.SelectedItems[0].SubItems[1].Text + " ; " + liste.SelectedItems[0].SubItems[2].Text + "\r\n" + liste.SelectedItems[0].ToolTipText : L.T("Sélectionnez une ligne pour lire son détail en entier."); };
            detail.Text = L.T("Sélectionnez une ligne pour lire son détail en entier.");
            minuteur.Tick += (s, e) => Charger();
            VisibleChanged += (s, e) => { minuteur.Enabled = Visible; if (Visible) Charger(); };
        }

        public void Charger()
        {
            if (Interlocked.CompareExchange(ref enCours, 1, 0) != 0)
            {
                // « Rien à vérifier » ne doit pas rester affiché sur des lignes figées (S105-11)
                if (VueSante.LectureBloquee(debutLecture, DateTime.Now)) { resume.Text = L.T("Lecture bloquée : affichage ancien."); resume.ForeColor = Theme.Jaune; }
                return;
            }
            debutLecture = DateTime.Now;
            int numero = ++chargement;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    var l = VueSante.Lignes(Commun.Lire<Etat>("etat.json"), Commun.Lire<EtatRemontee>("notifications.json"), DateTime.Now);
                    VueSante.AjouterMaj(l, Commun.Lire<EtatMaj>("maj.json"));
                    if (!IsHandleCreated) return;
                    try { BeginInvoke((Action)(() => { if (numero == chargement) Afficher(l); })); } catch (InvalidOperationException) { }
                }
                finally { Interlocked.Exchange(ref enCours, 0); }
            });
        }

        void Afficher(List<LigneSante> l)
        {
            int indice = liste.TopItem == null ? 0 : liste.TopItem.Index;
            string sujet = liste.SelectedItems.Count == 1 ? liste.SelectedItems[0].SubItems[0].Text : null;
            liste.BeginUpdate();
            liste.Items.Clear();
            foreach (var x in l)
            {
                var it = new ListViewItem(new[] { x.Sujet, x.Etat, x.Date, x.Detail, x.Source }) { ToolTipText = x.Detail };
                it.ForeColor = x.Gravite > 0 ? Theme.Jaune : Theme.Texte;
                liste.Items.Add(it);
                if (x.Sujet == sujet) it.Selected = true;
            }
            liste.EndUpdate();
            if (indice > 0 && indice < liste.Items.Count) liste.TopItem = liste.Items[indice];
            int n = l.Count(x => x.Gravite > 0);
            resume.Text = n == 0 ? L.T("Rien à vérifier.") : string.Format(L.T("{0} point(s) à vérifier."), n);
            resume.ForeColor = n == 0 ? Theme.TexteDim : Theme.Jaune;
        }
    }
}

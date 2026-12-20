//! Every sentence of the window, in both languages.

use crate::model::Language;

macro_rules! texts {
    ($($name:ident: $english:literal, $french:literal;)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum T { $($name),* }

        impl T {
            pub const ALL: &[T] = &[$(T::$name),*];

            pub fn get(self, language: Language) -> &'static str {
                match (self, language) {
                    $((T::$name, Language::English) => $english,
                      (T::$name, Language::French) => $french,)*
                }
            }
        }
    };
}

texts! {
    Network: "Network", "Réseau";
    NetworkHint: "What goes through the network cards, as the box sees it: a little more than the programs, for the headers.",
        "Ce qui passe par les cartes réseau, comme la box le voit : un peu plus que les programmes, pour les en-têtes.";
    Down: "Down", "Réception";
    Up: "Up", "Envoi";
    Total: "Total", "Total";
    Program: "Program", "Programme";
    Search: "Search a program or a server", "Chercher un programme ou un serveur";
    NothingYet: "Nothing on the network yet.", "Rien sur le réseau pour l'instant.";
    NoMatch: "No program matches.", "Aucun programme ne correspond.";
    Servers: "Servers", "Serveurs";
    NoServer: "No server for now.", "Aucun serveur pour l'instant.";
    Guessed: "Name given by the address, not asked by the program.",
        "Nom donné par l'adresse, pas demandé par le programme.";
    Open: "open", "ouverte";
    Listening: "Listening", "En écoute";
    Processes: "Processes", "Processus";
    CopyNameAddress: "Copy the name and address", "Copier le nom et l'adresse";
    Copied: "Copied", "Copié";
    Options: "Options", "Options";
    LanguageLabel: "Language", "Langue";
    Units: "Units", "Unités";
    Bytes: "Bytes (MB/s)", "Octets (Mo/s)";
    Bits: "Bits (Mbit/s)", "Bits (Mbit/s)";
    Loopback: "Show traffic inside the PC", "Montrer le trafic interne au PC";
    Reverse: "Look up the names of addresses", "Chercher le nom des adresses";
    Version: "Version", "Version";
    Back: "Back", "Retour";
    Close: "Close", "Fermer";
    Minimize: "Minimize", "Réduire";
    Partial: "Incomplete view", "Vue incomplète";
    PartialWhy: "Missing: video calls, games, system services and server names.",
        "Il manque les appels vidéo, les jeux, les services du système et le nom des serveurs.";
    ProbeWhat: "Allow starts a probe that counts everything and reads server names. It only looks: nothing is blocked or changed.",
        "Autoriser lance une sonde qui compte tout et lit le nom des serveurs. Elle ne fait que regarder : rien n'est bloqué ni modifié.";
    PartialWhyWindows: "Without administrator rights, Windows gives no rates: only each program's connections.",
        "Sans les droits d'administrateur, Windows ne donne aucun débit : seulement les connexions de chaque programme.";
    ProbeWhatWindows: "Allow restarts Polso as administrator, to count everything and read server names. It only looks: nothing is blocked or changed.",
        "Autoriser relance Polso en administrateur, pour tout compter et lire le nom des serveurs. Il ne fait que regarder : rien n'est bloqué ni modifié.";
    Starting: "Starting the count…", "Démarrage de la mesure…";
    AlreadyCounting: "Another Polso window is already counting.", "Une autre fenêtre de Polso compte déjà.";
    RefusedAdmin: "Administrator rights were not given.", "Les droits d'administrateur n'ont pas été donnés.";
    Allow: "Allow", "Autoriser";
    Refused: "The password was not given.", "Le mot de passe n'a pas été donné.";
    NoPkexec: "This PC has no pkexec to ask for the password: install polkit to count everything.",
        "Ce PC n'a pas pkexec pour demander le mot de passe : installez polkit pour tout compter.";
    Stopped: "Measuring stopped:", "La mesure s'est arrêtée :";
    Waiting: "Waiting for the password…", "En attente du mot de passe…";
    Demo: "Demo: made-up figures", "Démo : chiffres inventés";
}

/// Words that are the same in both languages.
pub const SAME: &[T] = &[T::Options, T::Total, T::Processes, T::Version, T::Bits];

/// « 4 idle programs ».
pub fn idle_programs(count: usize, language: Language) -> String {
    match (language, count) {
        (Language::English, 1) => "1 idle program".into(),
        (Language::English, n) => format!("{n} idle programs"),
        (Language::French, 1) => "1 programme inactif".into(),
        (Language::French, n) => format!("{n} programmes inactifs"),
    }
}

/// Under a list cut short.
pub fn more(count: usize, language: Language) -> String {
    match language {
        Language::English => format!("and {count} more"),
        Language::French => format!("et {count} de plus"),
    }
}

/// `size` is already written in the language.
pub fn untracked(size: &str, language: Language) -> String {
    match language {
        Language::English => format!("{size} could not be given to a program: too many connections at once."),
        Language::French => format!("{size} n'ont pas pu être attribués à un programme : trop de connexions à la fois."),
    }
}

/// `time` as « 12:03:41 ».
pub fn closed_at(time: &str, language: Language) -> String {
    match language {
        Language::English => format!("closed {time}"),
        Language::French => format!("fermée à {time}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_languages_are_there() {
        for text in T::ALL {
            assert!(!text.get(Language::English).is_empty(), "{text:?}");
            assert!(!text.get(Language::French).is_empty(), "{text:?}");
        }
    }

    #[test]
    fn french_differs_where_it_should() {
        for text in T::ALL.iter().filter(|t| !SAME.contains(t)) {
            assert_ne!(text.get(Language::English), text.get(Language::French), "{text:?}");
        }
    }

    #[test]
    fn the_labels_of_the_design() {
        let fr = Language::French;
        assert_eq!(T::Network.get(fr), "Réseau");
        assert_eq!((T::Down.get(fr), T::Up.get(fr)), ("Réception", "Envoi"));
        assert_eq!(T::Servers.get(fr), "Serveurs");
        assert_eq!(T::Listening.get(fr), "En écoute");
        assert_eq!(T::Processes.get(fr), "Processus");
        assert_eq!(T::Partial.get(fr), "Vue incomplète");
        assert_eq!(T::Allow.get(fr), "Autoriser");
        assert_eq!(T::Starting.get(fr), "Démarrage de la mesure…");
        assert_eq!(T::AlreadyCounting.get(fr), "Une autre fenêtre de Polso compte déjà.");
        assert_eq!(T::RefusedAdmin.get(fr), "Les droits d'administrateur n'ont pas été donnés.");
        assert_eq!(T::PartialWhyWindows.get(fr), "Sans les droits d'administrateur, Windows ne donne aucun débit : seulement les connexions de chaque programme.");
        assert_eq!(
            T::ProbeWhatWindows.get(fr),
            "Autoriser relance Polso en administrateur, pour tout compter et lire le nom des serveurs. Il ne fait que regarder : rien n'est bloqué ni modifié."
        );
    }

    #[test]
    fn counts_agree() {
        assert_eq!(idle_programs(1, Language::English), "1 idle program");
        assert_eq!(idle_programs(4, Language::English), "4 idle programs");
        assert_eq!(idle_programs(1, Language::French), "1 programme inactif");
        assert_eq!(idle_programs(4, Language::French), "4 programmes inactifs");
        assert_eq!(more(1, Language::English), "and 1 more");
        assert_eq!(more(12_000, Language::French), "et 12000 de plus");
    }
}

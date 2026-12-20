//! The options, kept in the config folder: the only file Polso writes.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::model::stats::Span;
use crate::model::{Language, Unit};

const FILE: &str = "config.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// None follows the PC.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<Language>,
    pub unit: Unit,
    pub loopback: bool,
    pub reverse: bool,
    pub span: Span,
}

impl Default for Config {
    fn default() -> Self {
        Self { language: None, unit: Unit::Bytes, loopback: false, reverse: true, span: Span::Minute }
    }
}

pub fn dir() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("polso"))
}

/// `locale` as systems write it: `fr-FR`, `fr_CA.UTF-8`, `en-US`…
fn language_of(locale: &str) -> Language {
    let language = locale.split(['-', '_', '.']).next().unwrap_or_default();
    match language.eq_ignore_ascii_case("fr") {
        true => Language::French,
        false => Language::English,
    }
}

impl Config {
    pub fn language(&self) -> Language {
        static OF_THIS_PC: LazyLock<Language> = LazyLock::new(|| language_of(&sys_locale::get_locale().unwrap_or_default()));
        self.language.unwrap_or(*OF_THIS_PC)
    }

    /// A damaged file is set aside rather than overwritten by the next save.
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(FILE);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| path.display().to_string()),
        };
        Ok(serde_json::from_slice(&bytes).unwrap_or_else(|_| {
            let _ = fs::rename(&path, dir.join(format!("{FILE}.bad")));
            Self::default()
        }))
    }

    /// Writes nothing as long as there is nothing to remember.
    pub fn save(&self, dir: &Path) -> Result<()> {
        let path = dir.join(FILE);
        if *self == Self::default() && !path.exists() {
            return Ok(());
        }
        fs::create_dir_all(dir)?;
        let partial = dir.join(format!("{FILE}.new"));
        fs::write(&partial, serde_json::to_vec_pretty(self)?)?;
        fs::rename(partial, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn changed() -> Config {
        Config { language: Some(Language::French), unit: Unit::Bits, loopback: true, reverse: false, span: Span::Hour }
    }

    #[test]
    fn french_on_a_french_pc_english_elsewhere() {
        for locale in ["fr-FR", "fr_CA.UTF-8", "fr", "FR"] {
            assert_eq!(language_of(locale), Language::French, "{locale}");
        }
        for locale in ["en-US", "de_DE.UTF-8", "C", "", "fry-NL", "frr"] {
            assert_eq!(language_of(locale), Language::English, "{locale}");
        }
        assert_eq!(changed().language(), Language::French);
    }

    #[test]
    fn options_are_remembered() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().join("polso");
        changed().save(&dir).unwrap();
        assert_eq!(Config::load(&dir).unwrap(), changed());
        Config::default().save(&dir).unwrap();
        assert_eq!(Config::load(&dir).unwrap(), Config::default());
    }

    #[test]
    fn nothing_is_written_when_nothing_is_changed() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().join("polso");
        assert_eq!(Config::load(&dir).unwrap(), Config::default());
        Config::default().save(&dir).unwrap();
        assert!(!dir.exists());
    }

    #[test]
    fn a_damaged_file_is_set_aside() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(FILE), b"{\"unit\": [").unwrap();
        assert_eq!(Config::load(dir.path()).unwrap(), Config::default());
        assert_eq!(fs::read(dir.path().join("config.json.bad")).unwrap(), b"{\"unit\": [");
    }

    #[test]
    fn a_missing_option_takes_its_default() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(FILE), b"{\"unit\": \"bits\"}").unwrap();
        assert_eq!(Config::load(dir.path()).unwrap(), Config { unit: Unit::Bits, ..Config::default() });
    }
}

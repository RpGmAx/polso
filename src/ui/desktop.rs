use std::path::Path;

const APP_ID: &str = "polso";
/// No dash: icon lookup falls back on the part before a dash, and themes may have one.
/// Set by build.rs, with a hash of the SVG.
const ICON_NAME: &str = env!("ICON_NAME");
const ICON_PREFIX: &str = "polso";
const APP_NAME: &str = "Polso";

/// Desktop Entry spec: a quoted argument escapes `"`, `` ` ``, `$` and `\`, and string
/// values escape the backslash once more.
fn quote_exec(path: &Path) -> String {
    let mut quoted = String::from("\"");
    for c in path.to_string_lossy().chars() {
        if matches!(c, '"' | '`' | '$' | '\\') {
            quoted.push_str("\\\\");
        }
        quoted.push(c);
    }
    quoted.push('"');
    quoted
}

/// Adds the AppImage to the applications menu.
pub fn add_to_menu(appimage: &Path) {
    let Some(data) = dirs::data_dir() else { return };
    let wrote = integrate(
        &data,
        appimage,
        &[
            (48, include_bytes!("../../assets/icons/polso-48.png")),
            (128, include_bytes!("../../assets/icons/polso-128.png")),
            (256, include_bytes!("../../assets/icons/polso-256.png")),
        ],
    );
    // KDE notices a changed desktop file late, and the taskbar shows its old icon meanwhile.
    if matches!(wrote, Ok(true)) {
        let _ = std::process::Command::new("kbuildsycoca6")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

fn desktop_entry(exec: &Path) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName={APP_NAME}\nComment=See which program uses the network\nExec={}\nIcon={ICON_NAME}\nTerminal=false\nCategories=Network;System;Monitor;\n",
        quote_exec(exec)
    )
}

/// Wayland compositors take a window's icon from the desktop file named after its app id.
/// `icons` are PNGs by size: KWin and Plasma list icon folders when they start, and
/// miss a `scalable` folder created later, while sized folders usually exist already.
/// `<prefix><hash>`: a bare prefix match would take another app's icon, such as `polsos`.
fn is_hashed(stem: &str, prefix: &str) -> bool {
    stem.strip_prefix(prefix)
        .is_some_and(|hash| hash.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Returns whether anything was written.
fn integrate(data_dir: &Path, exec: &Path, icons: &[(u32, &[u8])]) -> std::io::Result<bool> {
    // Icons go first: the desktop file is what Plasma watches.
    let mut files: Vec<_> = icons
        .iter()
        .map(|(size, png)| {
            (
                data_dir.join(format!("icons/hicolor/{size}x{size}/apps/{ICON_NAME}.png")),
                png.to_vec(),
            )
        })
        .collect();
    files.push((
        data_dir.join(format!("applications/{APP_ID}.desktop")),
        desktop_entry(exec).into_bytes(),
    ));
    for dir in ["48x48", "128x128", "256x256", "scalable"] {
        let Ok(entries) = std::fs::read_dir(data_dir.join(format!("icons/hicolor/{dir}/apps")))
        else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if is_hashed(stem, ICON_PREFIX) && stem != ICON_NAME {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    let mut wrote = false;
    for (path, content) in files {
        if std::fs::read(&path).ok().as_deref() == Some(content.as_slice()) {
            continue;
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&path, content)?;
        wrote = true;
    }
    Ok(wrote)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_quotes_the_exec_path() {
        let entry = desktop_entry(Path::new("/home/me/My Apps/polso.AppImage"));
        assert!(
            entry.contains("\nExec=\"/home/me/My Apps/polso.AppImage\"\n"),
            "{entry}"
        );
        assert!(entry.contains("\nName=Polso\n"));
        assert!(entry.contains(&format!("\nIcon={ICON_NAME}\n")));
        // A dash would make icon themes fall back on the part before it (Papirus has « merge »).
        assert!(ICON_NAME.starts_with("polso") && !ICON_NAME.contains('-'));
    }

    #[test]
    fn integrate_writes_once_and_follows_a_moved_appimage() {
        let data = tempfile::tempdir().unwrap();
        let icons: &[(u32, &[u8])] = &[(48, b"png48"), (256, b"png256")];

        assert!(integrate(data.path(), Path::new("/a/polso.AppImage"), icons).unwrap());
        assert!(!integrate(data.path(), Path::new("/a/polso.AppImage"), icons).unwrap());
        assert!(integrate(data.path(), Path::new("/b/polso.AppImage"), icons).unwrap());

        let entry =
            std::fs::read_to_string(data.path().join("applications/polso.desktop")).unwrap();
        assert!(entry.contains("Exec=\"/b/polso.AppImage\""));
        // Sized PNG folders: KWin and Plasma, already running, miss a new `scalable` folder.
        let icon = |size| {
            data.path()
                .join(format!("icons/hicolor/{size}x{size}/apps/{ICON_NAME}.png"))
        };
        assert_eq!(std::fs::read(icon(48)).unwrap(), b"png48");
        assert_eq!(std::fs::read(icon(256)).unwrap(), b"png256");
    }

    #[test]
    fn integrate_replaces_earlier_versions_of_the_icon() {
        let data = tempfile::tempdir().unwrap();
        let apps = data.path().join("icons/hicolor/48x48/apps");
        std::fs::create_dir_all(&apps).unwrap();
        for old in ["polso.png", "polsodeadbeef.png"] {
            std::fs::write(apps.join(old), "old").unwrap();
        }
        for keep in ["someoneelse.png", "polsos.png"] {
            std::fs::write(apps.join(keep), "keep").unwrap();
        }

        integrate(data.path(), Path::new("/a/polso.AppImage"), &[(48, b"new")]).unwrap();

        let mut names: Vec<_> = std::fs::read_dir(&apps)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                format!("{ICON_NAME}.png"),
                "polsos.png".into(),
                "someoneelse.png".into(),
            ]
        );
    }
}

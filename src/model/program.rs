//! Which program a process belongs to: what the person thinks of as one application.

use std::path::Path;

use super::proto::ProcessInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    App,
    Service,
    Container,
    Script,
    Wine,
    Exe,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProgramId {
    pub key: String,
    pub label: String,
    pub kind: Kind,
    /// Carries other programs' traffic (a tunnel, a port forwarder): not added to sums.
    pub relay: bool,
}

/// `ancestors`: the parent first, then its parent, and so on, as far as known.
pub fn of(process: &ProcessInfo, ancestors: &[&ProcessInfo]) -> ProgramId {
    let relay = RELAYS.contains(&file_name(&process.exe).as_str());
    // A shell started inside the unit means a terminal; one that started the unit is its launcher.
    let in_unit: Vec<&&ProcessInfo> = ancestors.iter().take_while(|a| a.cgroup == process.cgroup).collect();
    let launched_by_hand = in_unit[..in_unit.len().saturating_sub(1)].iter().any(|a| SHELLS.contains(&file_name(&a.exe).as_str()));
    let leaf = process.cgroup.rsplit('/').next().unwrap_or_default();
    let (kind, key, label) = match unit(leaf, process) {
        Some(found) if !launched_by_hand => found,
        _ => alone(process),
    };
    ProgramId { key, label, kind, relay }
}

const SHELLS: &[&str] = &["bash", "zsh", "fish", "sh", "dash", "ksh", "tcsh", "nu"];
const RELAYS: &[&str] = &["docker-proxy", "tailscaled", "openvpn", "wireguard-go", "slirp4netns", "pasta"];
const INTERPRETERS: &[&str] = &["node", "nodejs", "java", "ruby", "perl"];

fn file_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// The last part of a path written for Unix or for Windows.
fn last_part(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// The application, service or container a systemd unit stands for.
fn unit(leaf: &str, process: &ProcessInfo) -> Option<(Kind, String, String)> {
    let leaf = leaf.replace(r"\x2d", "-");
    if let Some(rest) = leaf.strip_prefix("app-") {
        let rest = ["gnome-", "kde-", "flatpak-"].iter().find_map(|p| rest.strip_prefix(p)).unwrap_or(rest);
        let id = strip_instance(rest);
        // Menus show app names capitalised, whatever the id says.
        let last = id.rsplit('.').next().unwrap_or(id);
        let mut chars = last.chars();
        let label = chars.next().map_or(String::new(), |first| first.to_uppercase().chain(chars).collect());
        return Some((Kind::App, format!("app:{id}"), label));
    }
    if let Some(id) = leaf.strip_prefix("docker-").and_then(|r| r.strip_suffix(".scope")) {
        let name = process.container.clone().unwrap_or_else(|| id.chars().take(12).collect());
        return Some((Kind::Container, format!("container:{id}"), format!("Docker: {name}")));
    }
    let name = leaf.strip_suffix(".service")?;
    (!name.contains('@')).then(|| (Kind::Service, format!("service:{name}"), name.to_owned()))
}

/// `org.x.App-1234.scope`, `steam@hash.service`, `x.service` → the application id.
fn strip_instance(unit: &str) -> &str {
    if let Some((id, _)) = unit.split_once('@') {
        return id;
    }
    let base = unit.strip_suffix(".scope").or_else(|| unit.strip_suffix(".service")).unwrap_or(unit);
    match base.rsplit_once('-') {
        Some((id, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => id,
        _ => base,
    }
}

fn alone(process: &ProcessInfo) -> (Kind, String, String) {
    let path = process.exe.to_string_lossy();
    if is_windows_path(&path) {
        return windows(process, &path);
    }
    let exe = file_name(&process.exe);
    let windows_program = process.cmdline.iter().find(|a| a.to_ascii_lowercase().ends_with(".exe"));
    if let Some(program) = windows_program {
        return (Kind::Wine, format!("wine:{program}"), last_part(program).to_owned());
    }
    if exe.starts_with("python") || INTERPRETERS.contains(&exe.as_str()) {
        let script = process.cmdline.iter().skip(1).find(|a| !a.starts_with('-'));
        if let Some(script) = script {
            return (Kind::Script, format!("script:{script}"), last_part(script).to_owned());
        }
    }
    if exe.is_empty() {
        let name = process.cmdline.first().cloned().unwrap_or_else(|| format!("{}", process.pid));
        return (Kind::Exe, format!("exe:{name}"), last_part(&name).to_owned());
    }
    (Kind::Exe, format!("exe:{}", process.exe.display()), exe)
}

fn is_windows_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with(r"\\") || (bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\')
}

/// Windows Update and its neighbours all run as svchost.exe: the service tells them apart.
fn windows(process: &ProcessInfo, path: &str) -> (Kind, String, String) {
    let file = last_part(path);
    if file.eq_ignore_ascii_case("svchost.exe") {
        if !process.services.is_empty() {
            let names = process.services.join(", ");
            return (Kind::Service, format!("svc:{names}"), names);
        }
        let group = process.cmdline.iter().skip_while(|a| !a.eq_ignore_ascii_case("-k")).nth(1);
        let label = group.map_or_else(|| "svchost".to_owned(), |g| format!("svchost ({g})"));
        return (Kind::Service, format!("svc:{label}"), label);
    }
    let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
    let label = process.description.clone().filter(|d| !d.trim().is_empty()).unwrap_or_else(|| stem.to_owned());
    (Kind::Exe, format!("exe:{}", path.to_lowercase()), label)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(exe: &str, cmdline: &[&str], cgroup: &str) -> ProcessInfo {
        ProcessInfo {
            exe: exe.into(),
            cmdline: cmdline.iter().map(|s| (*s).to_owned()).collect(),
            cgroup: cgroup.into(),
            ..Default::default()
        }
    }

    const USER_APPS: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice";

    fn app(exe: &str, leaf: &str) -> ProgramId {
        of(&process(exe, &[exe], &format!("{USER_APPS}/{leaf}")), &[])
    }

    #[test]
    fn desktop_units_are_applications() {
        let claude = app("/opt/Claude/claude", "app-com.anthropic.Claude-8054.scope");
        assert_eq!((claude.kind, claude.key.as_str(), claude.label.as_str()), (Kind::App, "app:com.anthropic.Claude", "Claude"));
        let steam = app("/home/u/.local/share/Steam/ubuntu12_64/steamwebhelper", "app-steam@45afbde36f3f4da08e2f1c687a8ebcfd.service");
        assert_eq!((steam.kind, steam.key.as_str(), steam.label.as_str()), (Kind::App, "app:steam", "Steam"));
        let chromium = app("/app/chromium/chrome", "app-flatpak-org.chromium.Chromium-1234.scope");
        assert_eq!((chromium.key.as_str(), chromium.label.as_str()), ("app:org.chromium.Chromium", "Chromium"));
        let firefox = app("/usr/lib/firefox/firefox", "app-gnome-firefox-99.scope");
        assert_eq!((firefox.key.as_str(), firefox.label.as_str()), ("app:firefox", "Firefox"));
        let escaped = app("/usr/bin/x", r"app-org.kde.dolphin\x2dbeta-12.scope");
        assert_eq!(escaped.key, "app:org.kde.dolphin-beta");
    }

    #[test]
    fn services_and_containers() {
        let resolved = of(&process("/usr/lib/systemd/systemd-resolved", &[], "/system.slice/systemd-resolved.service"), &[]);
        assert_eq!((resolved.kind, resolved.key.as_str(), resolved.label.as_str()), (Kind::Service, "service:systemd-resolved", "systemd-resolved"));
        let mut nginx = process("/usr/sbin/nginx", &["nginx"], "/system.slice/docker-abc123.scope");
        nginx.container = Some("web".into());
        let web = of(&nginx, &[]);
        assert_eq!((web.kind, web.key.as_str(), web.label.as_str()), (Kind::Container, "container:abc123", "Docker: web"));
    }

    #[test]
    fn a_shell_in_between_makes_the_process_stand_alone() {
        let konsole_scope = format!("{USER_APPS}/app-org.kde.konsole-4242.scope");
        let konsole = process("/usr/bin/konsole", &["konsole"], &konsole_scope);
        let zsh = process("/usr/bin/zsh", &["zsh"], &konsole_scope);
        let curl = process("/usr/bin/curl", &["curl", "https://example.org"], &konsole_scope);
        let id = of(&curl, &[&zsh, &konsole]);
        assert_eq!((id.kind, id.key.as_str(), id.label.as_str()), (Kind::Exe, "exe:/usr/bin/curl", "curl"));
        // Without a shell, the same process belongs to the application.
        assert_eq!(of(&curl, &[&konsole]).key, "app:org.kde.konsole");
    }

    #[test]
    fn a_launcher_script_at_the_top_of_the_unit_keeps_the_application() {
        let unit = format!("{USER_APPS}/app-steam@45afbde36f3f4da08e2f1c687a8ebcfd.service");
        let script = process("/usr/bin/bash", &["bash", "steam.sh"], &unit);
        let steam = process("/home/u/.local/share/Steam/ubuntu12_32/steam", &["steam"], &unit);
        let helper = process("/home/u/.local/share/Steam/ubuntu12_64/steamwebhelper", &["steamwebhelper"], &unit);
        let user_manager = process("/usr/lib/systemd/systemd", &["systemd", "--user"], "/user.slice/user-1000.slice/user@1000.service/init.scope");
        assert_eq!(of(&steam, &[&script, &user_manager]).key, "app:steam");
        assert_eq!(of(&helper, &[&steam, &script, &user_manager]).key, "app:steam");
        assert_eq!(of(&helper, &[&steam, &script]).key, "app:steam", "the unit's manager is not always known");
    }

    #[test]
    fn windows_programs_group_by_path_and_show_their_description() {
        let mut chrome = process(r"C:\Program Files\Google\Chrome\Application\chrome.exe", &["chrome.exe", "--type=renderer"], "");
        chrome.description = Some("Google Chrome".into());
        let id = of(&chrome, &[]);
        assert_eq!((id.kind, id.key.as_str(), id.label.as_str()), (Kind::Exe, r"exe:c:\program files\google\chrome\application\chrome.exe", "Google Chrome"));
        let bare = of(&process(r"C:\Tools\sync.exe", &["sync.exe"], ""), &[]);
        assert_eq!(bare.label, "sync");
    }

    #[test]
    fn svchost_is_split_by_service() {
        let mut update = process(r"C:\Windows\System32\svchost.exe", &["svchost.exe", "-k", "netsvcs", "-p"], "");
        update.services = vec!["Windows Update".into()];
        let id = of(&update, &[]);
        assert_eq!((id.kind, id.key.as_str(), id.label.as_str()), (Kind::Service, "svc:Windows Update", "Windows Update"));
        update.services = vec!["BITS".into(), "Delivery Optimization".into()];
        assert_eq!(of(&update, &[]).label, "BITS, Delivery Optimization");
        update.services.clear();
        assert_eq!(of(&update, &[]).label, "svchost (netsvcs)");
    }

    #[test]
    fn scripts_and_windows_programs() {
        let sync = of(&process("/usr/bin/python3.12", &["python3", "-u", "/opt/x/sync.py"], "/user.slice"), &[]);
        assert_eq!((sync.kind, sync.key.as_str(), sync.label.as_str()), (Kind::Script, "script:/opt/x/sync.py", "sync.py"));
        let game = of(&process("/usr/bin/wine64-preloader", &[r"C:\Games\x.exe", "-fullscreen"], "/user.slice"), &[]);
        assert_eq!((game.kind, game.label.as_str()), (Kind::Wine, "x.exe"));
    }

    #[test]
    fn relays_are_marked() {
        assert!(of(&process("/usr/bin/docker-proxy", &["docker-proxy"], "/system.slice/docker.service"), &[]).relay);
        assert!(!app("/opt/Claude/claude", "app-com.anthropic.Claude-1.scope").relay);
    }

    #[test]
    fn plain_executables_and_unknown_ones() {
        let id = of(&process("/usr/bin/curl", &["curl"], "/user.slice/user-1000.slice/session-2.scope"), &[]);
        assert_eq!((id.kind, id.key.as_str(), id.label.as_str()), (Kind::Exe, "exe:/usr/bin/curl", "curl"));
        let gone = of(&process("", &["kworker"], ""), &[]);
        assert_eq!(gone.label, "kworker");
    }
}

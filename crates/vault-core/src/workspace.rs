//! "Workspace" vaults: a whole project folder (AI stack, notes, keys,
//! tools' state) instead of one app.
//!
//! Layout inside the mounted vault:
//! - `workspace/` — the project itself (opened in the Finder on unlock);
//! - `.home/` — tools' state that would otherwise land in `~` (shell
//!   history, Claude Code config, XDG dirs, npm/pip caches, …);
//! - `.bv/shell.command` — opens a Terminal whose environment points all
//!   of that into the vault.
//!
//! There is no app process to watch: the vault stays open until it is
//! locked (manually or by a trigger). Locking first closes every process
//! that still uses the volume (shells, editors), see [`close_users`].

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::Result;

pub fn project_dir(mnt: &Path) -> PathBuf {
    mnt.join("workspace")
}

pub fn home_dir(mnt: &Path) -> PathBuf {
    mnt.join(".home")
}

pub fn shell_command(mnt: &Path) -> PathBuf {
    mnt.join(".bv").join("shell.command")
}

/// PIDs of the login shells Terminal started to run [`shell_command`]
/// (one per window, appended by the script itself).
fn terminals_file(mnt: &Path) -> PathBuf {
    mnt.join(".bv").join("terminals")
}

/// The part of [`shell_command`]'s path that shows up in the history of
/// the login shell Terminal runs it from (`<path> ; exit;`).
pub const SHELL_COMMAND_MARK: &str = "/.bv/shell.command";

fn sh_quote(p: &Path) -> String {
    format!("'{}'", p.to_string_lossy().replace('\'', r"'\''"))
}

/// Environment for tools started from the workspace terminal: everything
/// that keeps history, caches or config under `~` goes into the vault.
pub fn environment(mnt: &Path) -> Vec<(&'static str, PathBuf)> {
    let h = home_dir(mnt);
    vec![
        ("BV_WORKSPACE", project_dir(mnt)),
        ("HISTFILE", h.join("zsh_history")),
        ("ZDOTDIR", h.join("zdot")),
        ("CLAUDE_CONFIG_DIR", h.join("claude")),
        ("XDG_CONFIG_HOME", h.join("config")),
        ("XDG_DATA_HOME", h.join("data")),
        ("XDG_CACHE_HOME", h.join("cache")),
        ("XDG_STATE_HOME", h.join("state")),
        ("DOCKER_CONFIG", h.join("docker")),
        ("LIMA_HOME", mnt.join("lima")),
        ("COLIMA_HOME", mnt.join("colima")),
        ("OLLAMA_MODELS", mnt.join("models")),
        ("npm_config_cache", h.join("npm")),
        ("PIP_CACHE_DIR", h.join("pip")),
        ("PYTHONPYCACHEPREFIX", h.join("pycache")),
        ("PYTHON_HISTORY", h.join("python_history")),
        ("NODE_REPL_HISTORY", h.join("node_repl_history")),
        ("SQLITE_HISTORY", h.join("sqlite_history")),
        ("PSQL_HISTORY", h.join("psql_history")),
    ]
}

/// Settings that are not paths: no Apple per-window shell sessions, no
/// `less` / Ollama REPL history files.
pub const EXTRA_ENV: &[(&str, &str)] = &[
    ("SHELL_SESSIONS_DISABLE", "1"),
    ("LESSHISTFILE", "-"),
    ("OLLAMA_NOHISTORY", "1"),
];

fn extra_exports() -> String {
    let mut s = String::from("export");
    for (k, v) in EXTRA_ENV {
        s.push_str(&format!(" {k}={v}"));
    }
    s.push('\n');
    s
}

/// Create the layout and (re)write the terminal launcher. Called on every
/// unlock: the mountpoint moves with the store (e.g. a disguise).
pub fn prepare(mnt: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(project_dir(mnt))?;
    let env = environment(mnt);
    for (k, v) in &env {
        // Directories only; history files are created by the tools.
        if !k.ends_with("HISTORY") && *k != "HISTFILE" {
            std::fs::create_dir_all(v)?;
        }
    }
    let zdot = home_dir(mnt).join("zdot");
    // The user's own zsh setup still applies; our paths are re-set after
    // it, and Apple's per-window session history (~/.zsh_sessions) is off.
    let mut rc = String::from("[ -f \"$HOME/.zshrc\" ] && source \"$HOME/.zshrc\"\n");
    for (k, v) in &env {
        rc.push_str(&format!("export {k}={}\n", sh_quote(v)));
    }
    rc.push_str(&extra_exports());
    // Every command goes into the vault's history at once: a shell stopped
    // at lock time cannot lose it.
    rc.push_str("setopt INC_APPEND_HISTORY\n");
    rc.push_str("(( SAVEHIST > 0 )) || SAVEHIST=10000\n(( HISTSIZE > 0 )) || HISTSIZE=10000\n");
    rc.push_str("cd \"$BV_WORKSPACE\" 2>/dev/null\n");
    std::fs::write(zdot.join(".zshrc"), rc)?;
    std::fs::write(
        zdot.join(".zshenv"),
        "export SHELL_SESSIONS_DISABLE=1\n[ -f \"$HOME/.zshenv\" ] && source \"$HOME/.zshenv\"\n",
    )?;
    // Terminal runs this from the user's login shell (`<path> ; exit;`).
    // The workspace shell is a grandchild so that neither this script nor
    // its parent keeps the volume busy, and the chain ends with status 0:
    // Terminal's default ("close if the shell exited cleanly") then closes
    // the window when the vault is locked. The login shell's PID is kept so
    // locking can wait for it to write its history, then remove our lines
    // from it (see `traces::scrub_shell_history`).
    let mut script =
        String::from("#!/bin/zsh -f\n# Workspace terminal (rewritten on every unlock).\n");
    for (k, v) in &env {
        script.push_str(&format!("export {k}={}\n", sh_quote(v)));
    }
    script.push_str(&extra_exports());
    script.push_str(&format!(
        "print -r -- $PPID >> {} 2>/dev/null\n",
        sh_quote(&terminals_file(mnt))
    ));
    script.push_str(
        "clear\ncd /\nexec /bin/zsh -fc '(cd \"$BV_WORKSPACE\" && exec /bin/zsh -i); exit 0'\n",
    );
    let cmd = shell_command(mnt);
    std::fs::create_dir_all(cmd.parent().unwrap_or(mnt))?;
    std::fs::write(&cmd, script)?;
    std::fs::set_permissions(&cmd, std::fs::Permissions::from_mode(0o700))?;
    crate::services::write_example(mnt)?;
    docker_plugins(&home_dir(mnt).join("docker"))?;
    Ok(())
}

/// Docker CLI plugins installed by Homebrew (`docker compose`, `buildx`).
const DOCKER_PLUGIN_DIRS: [&str; 2] = [
    "/opt/homebrew/lib/docker/cli-plugins",
    "/usr/local/lib/docker/cli-plugins",
];

/// The vault's own Docker config (`DOCKER_CONFIG`) must name Homebrew's
/// plugin folders, or `docker compose` is "not a docker command". Other
/// settings (contexts Colima adds) are kept.
fn docker_plugins(dir: &Path) -> Result<()> {
    use serde_json::{json, Value};
    std::fs::create_dir_all(dir)?;
    let p = dir.join("config.json");
    let mut cfg: Value = std::fs::read(&p)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_else(|| json!({}));
    let Some(obj) = cfg.as_object_mut() else {
        return Ok(());
    };
    if obj.contains_key("cliPluginsExtraDirs") {
        return Ok(());
    }
    obj.insert("cliPluginsExtraDirs".into(), json!(DOCKER_PLUGIN_DIRS));
    std::fs::write(&p, serde_json::to_vec_pretty(&cfg)?)?;
    Ok(())
}

/// At unlock: Terminal windows of an earlier session are gone. (Not in
/// [`prepare`], which also runs when another window is opened.)
pub fn forget_terminals(mnt: &Path) {
    let _ = std::fs::remove_file(terminals_file(mnt));
}

/// The workspace's own browser profile (Brave): history, cookies and cache
/// of the local web UIs (Open WebUI, n8n, …) stay in the vault.
pub fn browser_dir(mnt: &Path) -> PathBuf {
    home_dir(mnt).join("browser")
}

/// A local address: `http(s)://127.0.0.1|localhost|[::1]`, optional port
/// and path. The workspace browser opens nothing else from the app.
pub fn is_local_url(url: &str) -> bool {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"));
    let Some(rest) = rest else {
        return false;
    };
    let host_port = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if let Some(h) = host_port.strip_prefix('[') {
        match h.split_once(']') {
            Some((h, tail)) if tail.is_empty() || tail.starts_with(':') => h,
            _ => return false,
        }
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let port_ok = match host_port.rsplit_once(':') {
        Some((_, p)) if !host_port.ends_with(']') => !p.is_empty() && p.parse::<u16>().is_ok(),
        _ => true,
    };
    port_ok && matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// Arguments for the workspace browser: its own profile and cache in the
/// vault, no first-run pages, no sync, no crash dumps, and `url`.
pub fn browser_args(mnt: &Path, url: &str) -> Vec<std::ffi::OsString> {
    let mut user_data = std::ffi::OsString::from("--user-data-dir=");
    user_data.push(browser_dir(mnt));
    let mut cache = std::ffi::OsString::from("--disk-cache-dir=");
    cache.push(home_dir(mnt).join("browser-cache"));
    vec![
        user_data,
        cache,
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        "--disable-sync".into(),
        "--disable-crash-reporter".into(),
        "--disable-breakpad".into(),
        url.into(),
    ]
}

/// Open a local web UI in the workspace browser (a running one gets a new
/// tab). Locking closes it with everything else that uses the volume.
pub fn open_browser(mnt: &Path, url: &str) -> Result<()> {
    if !is_local_url(url) {
        return Err(crate::error::Error::Invalid("not a local address"));
    }
    let bin = crate::browser::detect(crate::browser::Browser::Brave)
        .ok_or(crate::error::Error::BrowserMissing)?;
    std::fs::create_dir_all(browser_dir(mnt))?;
    crate::browser::launch_app(&bin, browser_args(mnt, url), vec![])?;
    Ok(())
}

/// Show the project folder in the Finder.
pub fn open_folder(mnt: &Path) {
    let _ = Command::new("/usr/bin/open")
        .arg(project_dir(mnt))
        .stdin(Stdio::null())
        .status();
}

/// Open a Terminal window with the workspace environment.
pub fn open_terminal(mnt: &Path) -> Result<()> {
    let status = Command::new("/usr/bin/open")
        .args(["-a", "Terminal"])
        .arg(shell_command(mnt))
        .stdin(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(crate::error::Error::Command {
            tool: "open",
            detail: "Terminal did not open".into(),
        })
    }
}

/// Login shells of the workspace Terminal windows opened since unlock.
pub fn terminal_shells(mnt: &Path) -> Vec<i32> {
    std::fs::read_to_string(terminals_file(mnt))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().parse().ok())
        .filter(|p: &i32| *p > 1)
        .collect()
}

/// Wait up to `timeout` for `pids` to exit (a login shell writes its
/// history as it exits).
pub fn wait_exit(pids: &[i32], timeout: Duration) {
    let start = Instant::now();
    // SAFETY: kill(pid, 0) only checks that the process exists.
    while pids.iter().any(|p| unsafe { libc::kill(*p, 0) } == 0) && start.elapsed() < timeout {
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// PIDs (other than ours) with files open on the volume mounted at `mnt`.
pub fn users(mnt: &Path) -> Vec<i32> {
    let Ok(out) = Command::new("/usr/sbin/lsof")
        .arg("-t")
        .arg(mnt)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return vec![];
    };
    let own = std::process::id() as i32;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.trim().parse().ok())
        .filter(|p| *p != own && !is_system_process(*p))
        .collect()
}

/// macOS's own processes (Finder, Terminal itself, Spotlight, Quick Look,
/// …) are never stopped: only what the user runs in the workspace
/// (shells, editors, tools, apps). The volume is force-detached anyway.
fn is_system_process(pid: i32) -> bool {
    is_system_path(&executable(pid))
}

fn executable(pid: i32) -> String {
    Command::new("/bin/ps")
        .args(["-o", "comm=", "-p", &pid.to_string()])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// Interactive shells ignore SIGTERM; on SIGHUP (their terminal went away)
/// they save their history and exit.
fn is_shell(exe: &str) -> bool {
    let name = exe
        .rsplit('/')
        .next()
        .unwrap_or(exe)
        .trim_start_matches('-');
    matches!(
        name,
        "zsh" | "bash" | "sh" | "dash" | "ksh" | "tcsh" | "csh" | "fish"
    )
}

fn is_system_path(exe: &str) -> bool {
    exe.is_empty()
        || [
            "/System/",
            "/usr/libexec/",
            "/usr/sbin/",
            "/sbin/",
            "/Library/Apple/",
        ]
        .iter()
        .any(|p| exe.starts_with(p))
}

/// An app's self-updater (Squirrel's `ShipIt`, used by Slack and other
/// Electron apps) swaps the app bundle after the app quits. Stopped half
/// way, it leaves the vault's copy missing or broken.
fn is_updater(exe: &str) -> bool {
    exe.rsplit('/').next() == Some("ShipIt") || exe.contains("/Squirrel.framework/")
}

/// Before a lock: give a running self-updater on the volume up to `max` to
/// finish. Returns whether one was waited for.
pub fn wait_for_updaters(mnt: &Path, max: Duration) -> bool {
    let start = Instant::now();
    let mut waited = false;
    while start.elapsed() < max && users(mnt).iter().any(|p| is_updater(&executable(*p))) {
        waited = true;
        std::thread::sleep(Duration::from_millis(500));
    }
    waited
}

/// Ask every process using the volume to quit (SIGHUP for shells,
/// SIGTERM for the rest: both save and exit), wait up to `grace`, then
/// SIGKILL the rest, so the volume can be detached. Returns how many were
/// stopped.
pub fn close_users(mnt: &Path, grace: Duration) -> usize {
    let pids = users(mnt);
    for p in &pids {
        let sig = if is_shell(&executable(*p)) {
            libc::SIGHUP
        } else {
            libc::SIGTERM
        };
        // SAFETY: plain kill(2) on PIDs lsof reported for this volume.
        unsafe {
            libc::kill(*p, sig);
        }
    }
    let start = Instant::now();
    while start.elapsed() < grace && !users(mnt).is_empty() {
        std::thread::sleep(Duration::from_millis(200));
    }
    for p in users(mnt) {
        // SAFETY: as above.
        unsafe {
            libc::kill(p, libc::SIGKILL);
        }
    }
    pids.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_processes_are_never_stopped() {
        for exe in [
            "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
            "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            "/usr/libexec/mds",
            "",
        ] {
            assert!(is_system_path(exe), "{exe}");
        }
        for exe in [
            "/bin/zsh",
            "/usr/bin/vim",
            "/Applications/Visual Studio Code.app/Contents/MacOS/Code",
        ] {
            assert!(!is_system_path(exe), "{exe}");
        }
        assert!(is_shell("/bin/zsh") && is_shell("-zsh") && is_shell("bash"));
        assert!(is_updater(
            "/x/app/Slack.app/Contents/Frameworks/Squirrel.framework/Resources/ShipIt"
        ));
        assert!(is_updater("/v/ShipIt") && !is_updater("/v/Slack") && !is_updater("/bin/zsh"));
        assert!(!is_shell("/usr/bin/vim") && !is_shell(""));
    }

    #[test]
    fn only_local_addresses_open_in_the_workspace_browser() {
        for ok in [
            "http://127.0.0.1:3000",
            "http://localhost:5678/home",
            "https://127.0.0.1",
            "http://[::1]:8080/x?y#z",
            "http://127.0.0.1:4000/ui",
        ] {
            assert!(is_local_url(ok), "{ok}");
        }
        for bad in [
            "https://example.com",
            "http://127.0.0.1.evil.com",
            "http://localhost.evil.com:80",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://evil.com/?127.0.0.1",
            "http://user@evil.com",
            "",
        ] {
            assert!(!is_local_url(bad), "{bad}");
        }
        let mnt = Path::new("/v/mnt");
        let args = browser_args(mnt, "http://127.0.0.1:3000");
        assert_eq!(args[0], "--user-data-dir=/v/mnt/.home/browser");
        assert_eq!(args.last().unwrap(), "http://127.0.0.1:3000");
    }

    #[test]
    fn prepare_points_everything_into_the_vault() {
        let d = tempfile::tempdir().unwrap();
        let mnt = d.path().join("mnt it's");
        prepare(&mnt).unwrap();
        assert!(project_dir(&mnt).is_dir());
        assert!(home_dir(&mnt).join("claude").is_dir());
        assert!(mnt.join("lima").is_dir() && mnt.join("models").is_dir());
        let script = std::fs::read_to_string(shell_command(&mnt)).unwrap();
        for (k, v) in environment(&mnt) {
            assert!(v.starts_with(&mnt), "{k} outside the vault");
            assert!(script.contains(&format!("export {k}=")), "{k}");
        }
        assert!(script.contains("SHELL_SESSIONS_DISABLE=1"));
        // The quote in the path is escaped for the shell.
        assert!(script.contains(r"mnt it'\''s"));
        let rc = std::fs::read_to_string(home_dir(&mnt).join("zdot/.zshrc")).unwrap();
        assert!(rc.find("source \"$HOME/.zshrc\"").unwrap() < rc.find("export HISTFILE").unwrap());
        assert!(rc.contains("INC_APPEND_HISTORY"));
        // The workspace shell runs neither in this script nor in its parent
        // (so they do not hold the volume), and the chain exits cleanly.
        assert!(script.contains("cd /\nexec /bin/zsh -fc"));
        assert!(script.ends_with("exit 0'\n"));
        assert!(shell_command(&mnt)
            .to_string_lossy()
            .ends_with(SHELL_COMMAND_MARK));
        std::fs::write(terminals_file(&mnt), "123\nx\n1\n").unwrap();
        assert_eq!(terminal_shells(&mnt), [123]);
        // Another window keeps the list; a new unlock forgets it.
        prepare(&mnt).unwrap();
        assert_eq!(terminal_shells(&mnt), [123]);
        forget_terminals(&mnt);
        assert!(terminal_shells(&mnt).is_empty());
        assert!(script.contains("OLLAMA_NOHISTORY=1"));
        assert!(
            crate::services::config_path(&mnt).is_file(),
            "example written"
        );
        // Idempotent.
        prepare(&mnt).unwrap();
    }
}

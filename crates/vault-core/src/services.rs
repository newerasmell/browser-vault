//! Services of a workspace vault (AI Vault phase 2): a Docker engine
//! (Colima), Ollama, a compose stack (Postgres, n8n, …) — anything the
//! user lists in `workspace/services.toml`.
//!
//! They start in order after unlock and stop in reverse order before the
//! volume is detached, so a VM disk or a database is never cut off
//! mid-write. Each runs with the workspace environment and `HOME` inside
//! the vault (`.home`), so whatever a tool writes "to ~" stays encrypted;
//! output goes to `.home/logs/<name>.log`.
//!
//! A service is either
//! - a **daemon**: `start` is the service itself (`ollama serve`); it is
//!   stopped with SIGTERM to its process group, SIGKILL after
//!   [`DAEMON_GRACE`]; or
//! - a **job pair**: `start` brings something up and returns (`colima
//!   start`, `docker compose up -d`), `stop` takes it down.
//!
//! State lives in `.bv/services/` on the volume: `<name>.state` (one line,
//! see [`State`]), `<name>.pid` (process group of a running command).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

pub const CONFIG: &str = "services.toml";
/// A daemon gets this long to exit after SIGTERM.
pub const DAEMON_GRACE: Duration = Duration::from_secs(10);
const DEFAULT_START_TIMEOUT: u64 = 300;
const DEFAULT_READY_TIMEOUT: u64 = 120;
const DEFAULT_STOP_TIMEOUT: u64 = 180;
/// Where Homebrew and other installers put tools; a GUI app's PATH has
/// only the system directories.
const EXTRA_PATH: &str = "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin";

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    pub start: String,
    #[serde(default)]
    pub stop: Option<String>,
    #[serde(default)]
    pub ready: Option<String>,
    /// Seconds for `start` (job pair) or `ready` to succeed.
    #[serde(default)]
    pub timeout: Option<u64>,
}

/// A local web UI shown as a button (opens in the workspace browser).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub name: String,
    pub url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    #[serde(default)]
    service: Vec<Service>,
    #[serde(default)]
    link: Vec<Link>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Status {
    pub name: String,
    /// `waiting`, `starting`, `running`, `failed`, `exited`, `stopping`,
    /// `stopped`.
    pub state: String,
    /// Short reason for `failed` / `exited`.
    pub detail: String,
}

pub fn config_path(mnt: &Path) -> PathBuf {
    crate::workspace::project_dir(mnt).join(CONFIG)
}

fn state_dir(mnt: &Path) -> PathBuf {
    mnt.join(".bv").join("services")
}

pub fn log_path(mnt: &Path, name: &str) -> PathBuf {
    crate::workspace::home_dir(mnt)
        .join("logs")
        .join(format!("{name}.log"))
}

fn stopping_flag(mnt: &Path) -> PathBuf {
    state_dir(mnt).join(".stopping")
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 40
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Parse a `services.toml`. Names must be unique and plain (they become
/// file names).
pub fn parse(text: &str) -> Result<Vec<Service>> {
    parse_all(text).map(|(s, _)| s)
}

/// Services and links. Links must be local addresses
/// ([`crate::workspace::is_local_url`]) with a short name.
pub fn parse_all(text: &str) -> Result<(Vec<Service>, Vec<Link>)> {
    let f: ConfigFile = toml::from_str(text).map_err(|_| Error::Invalid("services.toml"))?;
    let mut seen = std::collections::HashSet::new();
    for s in &f.service {
        if !valid_name(&s.name) || !seen.insert(s.name.clone()) || s.start.trim().is_empty() {
            return Err(Error::Invalid("services.toml"));
        }
    }
    for l in &f.link {
        let n = l.name.trim();
        if n.is_empty() || n.chars().count() > 30 || !crate::workspace::is_local_url(&l.url) {
            return Err(Error::Invalid("services.toml"));
        }
    }
    Ok((f.service, f.link))
}

/// The links of a mounted workspace (none without a config file).
pub fn links(mnt: &Path) -> Result<Vec<Link>> {
    match fs::read_to_string(config_path(mnt)) {
        Ok(t) => parse_all(&t).map(|(_, l)| l),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e.into()),
    }
}

/// The services of a mounted workspace (none without a config file).
pub fn load(mnt: &Path) -> Result<Vec<Service>> {
    match fs::read_to_string(config_path(mnt)) {
        Ok(t) => parse(&t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e.into()),
    }
}

/// Write the commented example once (it starts nothing).
pub fn write_example(mnt: &Path) -> Result<()> {
    let p = config_path(mnt);
    if !p.exists() {
        fs::write(p, EXAMPLE)?;
    }
    Ok(())
}

const EXAMPLE: &str = r##"# Services of this workspace. They start in this order when the vault is
# unlocked and stop in reverse order when it is locked. Their data, their
# logs (.home/logs) and everything they write to "~" stay in the vault.
#
# Each [[service]] has:
#   name    - short name (letters, digits, - and _)
#   start   - shell command, run in the workspace folder.
#             Without `stop`, it is the service itself; locking stops it
#             (SIGTERM, then SIGKILL after 10 s).
#   stop    - with it, `start` must finish (e.g. it starts a VM or
#             containers in the background) and `stop` runs when locking.
#   ready   - optional command that succeeds once the service is up; the
#             next service waits for it.
#   timeout - seconds for `start` (with `stop`) or `ready` (default 300/120).
#
# Each [[link]] (name, url) is a button that opens a local web UI
# (http://127.0.0.1:… only) in the workspace's own browser profile, whose
# history and cookies stay in the vault.
#
# Remove the "# " in front of the lines to use the example below:
# Docker engine (Colima), Ollama, and a compose stack (Postgres, n8n).
# Install the tools first: brew install colima docker docker-compose ollama
#
# [[service]]
# name = "colima"
# start = 'colima start --cpu 4 --memory 8 --mount "$BV_WORKSPACE:w"'
# stop = "colima stop"
# ready = "docker info"
# timeout = 600
#
# [[service]]
# name = "ollama"
# start = "ollama serve"
# ready = "ollama list"
#
# [[service]]
# name = "stack"
# start = "docker compose -f stack/compose.yml up -d"
# stop = "docker compose -f stack/compose.yml down"
#
# [[link]]
# name = "Open WebUI"
# url = "http://127.0.0.1:3000"
"##;

fn set_state(mnt: &Path, name: &str, state: &str, detail: &str) {
    let line = if detail.is_empty() {
        state.to_string()
    } else {
        format!("{state} {detail}")
    };
    let _ = fs::write(state_dir(mnt).join(format!("{name}.state")), line);
}

fn read_state(mnt: &Path, name: &str) -> Option<(String, String)> {
    let s = fs::read_to_string(state_dir(mnt).join(format!("{name}.state"))).ok()?;
    let s = s.trim();
    let (a, b) = s.split_once(' ').unwrap_or((s, ""));
    Some((a.to_string(), b.to_string()))
}

fn pid_file(mnt: &Path, name: &str) -> PathBuf {
    state_dir(mnt).join(format!("{name}.pid"))
}

fn stopping(mnt: &Path) -> bool {
    stopping_flag(mnt).exists()
}

/// A shell running `cmd` in the workspace, in its own process group, with
/// the workspace environment, `HOME` in the vault and output to the log.
/// `quiet`: output discarded (a `ready` probe polled every 2 s).
fn spawn(mnt: &Path, name: &str, cmd: &str, quiet: bool) -> Result<Child> {
    use std::os::unix::process::CommandExt;
    let (out, err) = if quiet {
        (Stdio::null(), Stdio::null())
    } else {
        let log = log_path(mnt, name);
        fs::create_dir_all(log.parent().unwrap_or(mnt))?;
        let out = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)?;
        let err = out.try_clone()?;
        (Stdio::from(out), Stdio::from(err))
    };
    let mut c = Command::new(shell());
    c.arg("-fc")
        .arg(cmd)
        .current_dir(crate::workspace::project_dir(mnt))
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(err)
        .process_group(0);
    for (k, v) in crate::workspace::environment(mnt) {
        c.env(k, v);
    }
    c.env("HOME", crate::workspace::home_dir(mnt));
    let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin:/usr/sbin:/sbin".into());
    c.env("PATH", format!("{EXTRA_PATH}:{path}"));
    for (k, v) in crate::workspace::EXTRA_ENV {
        c.env(k, v);
    }
    Ok(c.spawn()?)
}

fn shell() -> &'static str {
    if Path::new("/bin/zsh").exists() {
        "/bin/zsh"
    } else {
        "/bin/sh"
    }
}

fn log_line(mnt: &Path, name: &str, msg: &str) {
    use std::io::Write;
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path(mnt, name))
    {
        let _ = writeln!(f, "--- {msg}");
    }
}

/// Signal a whole process group.
fn kill_group(pgid: i32, sig: i32) {
    if pgid > 1 {
        // SAFETY: kill(2) on a process group we created.
        unsafe {
            libc::kill(-pgid, sig);
        }
    }
}

fn group_alive(pgid: i32) -> bool {
    // SAFETY: signal 0 only checks for existence.
    pgid > 1 && unsafe { libc::kill(-pgid, 0) } == 0
}

/// Wait for `child` up to `timeout`, also giving up when the vault is
/// being locked. `None`: still running.
fn wait_for(mnt: &Path, child: &mut Child, timeout: Duration) -> Option<std::process::ExitStatus> {
    let start = Instant::now();
    loop {
        if let Ok(Some(st)) = child.try_wait() {
            return Some(st);
        }
        if start.elapsed() >= timeout || stopping(mnt) {
            return None;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn describe(st: std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match (st.code(), st.signal()) {
        (Some(c), _) => format!("exit code {c}"),
        (None, Some(s)) => format!("signal {s}"),
        _ => "ended".into(),
    }
}

/// Run a short command (job `start`/`stop`, `ready`) to completion within
/// `timeout`. Its process group is killed on timeout. `key` names its PID
/// file (so a lock can stop it); `honour_stop`: give up when locking.
fn run(
    mnt: &Path,
    name: &str,
    key: &str,
    cmd: &str,
    timeout: Duration,
    honour_stop: bool,
) -> std::result::Result<(), String> {
    let mut child = spawn(mnt, name, cmd, key != name).map_err(|e| e.to_string())?;
    let pgid = child.id() as i32;
    let _ = fs::write(pid_file(mnt, key), pgid.to_string());
    let r = if honour_stop {
        wait_for(mnt, &mut child, timeout)
    } else {
        let start = Instant::now();
        loop {
            if let Ok(Some(st)) = child.try_wait() {
                break Some(st);
            }
            if start.elapsed() >= timeout {
                break None;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    let _ = fs::remove_file(pid_file(mnt, key));
    match r {
        Some(st) if st.success() => Ok(()),
        Some(st) => Err(describe(st)),
        None => {
            kill_group(pgid, libc::SIGTERM);
            std::thread::sleep(Duration::from_millis(500));
            kill_group(pgid, libc::SIGKILL);
            let _ = child.wait();
            Err("timed out".into())
        }
    }
}

/// Poll `ready` every 2 s until it succeeds, the daemon dies, the vault is
/// being locked or `timeout` passes.
fn wait_ready(
    mnt: &Path,
    s: &Service,
    ready: &str,
    daemon: Option<i32>,
    timeout: Duration,
) -> bool {
    let start = Instant::now();
    loop {
        let key = format!("{}.ready", s.name);
        if run(mnt, &s.name, &key, ready, Duration::from_secs(30), true).is_ok() {
            return true;
        }
        if daemon.is_some_and(|g| !group_alive(g)) || stopping(mnt) || start.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Start every service in order (called in the background after unlock).
/// A failed service is reported and the next one is still started.
pub fn start_all(mnt: &Path) {
    let _ = fs::create_dir_all(state_dir(mnt));
    let _ = fs::remove_file(stopping_flag(mnt));
    let _ = fs::remove_file(state_dir(mnt).join("_config"));
    let services = match load(mnt) {
        Ok(s) => s,
        Err(_) => {
            let _ = fs::write(state_dir(mnt).join("_config"), "invalid");
            return;
        }
    };
    for s in &services {
        set_state(mnt, &s.name, "waiting", "");
    }
    for s in &services {
        if stopping(mnt) {
            return;
        }
        start_one(mnt, s);
    }
}

fn start_one(mnt: &Path, s: &Service) {
    set_state(mnt, &s.name, "starting", "");
    log_line(mnt, &s.name, "starting");
    let ready_timeout = Duration::from_secs(s.timeout.unwrap_or(DEFAULT_READY_TIMEOUT));
    let daemon = if s.stop.is_some() {
        let t = Duration::from_secs(s.timeout.unwrap_or(DEFAULT_START_TIMEOUT));
        if let Err(e) = run(mnt, &s.name, &s.name, &s.start, t, true) {
            if !stopping(mnt) {
                set_state(mnt, &s.name, "failed", &e);
                log_line(mnt, &s.name, &format!("start failed: {e}"));
            }
            return;
        }
        None
    } else {
        let mut child = match spawn(mnt, &s.name, &s.start, false) {
            Ok(c) => c,
            Err(e) => {
                set_state(mnt, &s.name, "failed", &e.to_string());
                return;
            }
        };
        let pgid = child.id() as i32;
        let _ = fs::write(pid_file(mnt, &s.name), pgid.to_string());
        // Reap it and record an unexpected exit (unless it was stopped, or
        // a restart already replaced it).
        let m = mnt.to_path_buf();
        let name = s.name.clone();
        std::thread::spawn(move || {
            let st = child.wait();
            let current = fs::read_to_string(pid_file(&m, &name)).ok();
            if stopping(&m) || current.as_deref().map(str::trim) != Some(&pgid.to_string()) {
                return;
            }
            let _ = fs::remove_file(pid_file(&m, &name));
            let detail = st.map(describe).unwrap_or_default();
            log_line(&m, &name, &format!("exited: {detail}"));
            set_state(&m, &name, "exited", &detail);
        });
        Some(pgid)
    };
    if let Some(ready) = &s.ready {
        if !wait_ready(mnt, s, ready, daemon, ready_timeout) {
            if !stopping(mnt) && read_state(mnt, &s.name).is_some_and(|(st, _)| st == "starting") {
                set_state(mnt, &s.name, "failed", "not ready");
                log_line(mnt, &s.name, "not ready in time");
            }
            return;
        }
    }
    if read_state(mnt, &s.name).is_some_and(|(st, _)| st == "starting") {
        set_state(mnt, &s.name, "running", "");
        log_line(mnt, &s.name, "running");
    }
}

/// Stop every service in reverse order (called before the volume is
/// detached). Waits for each; never fails.
pub fn stop_all(mnt: &Path) -> usize {
    let dir = state_dir(mnt);
    if !dir.is_dir() {
        return 0;
    }
    let _ = fs::write(stopping_flag(mnt), "");
    let services = load(mnt).unwrap_or_default();
    let mut n = 0;
    for s in services.iter().rev() {
        let Some((state, _)) = read_state(mnt, &s.name) else {
            continue;
        };
        if state == "stopped" {
            continue;
        }
        n += 1;
        set_state(mnt, &s.name, "stopping", "");
        log_line(mnt, &s.name, "stopping");
        // A running command first (daemon, or a `start` still busy).
        stop_pid_file(mnt, &s.name);
        if let Some(stop) = &s.stop {
            if state != "waiting" {
                if let Err(e) = run(
                    mnt,
                    &s.name,
                    &s.name,
                    stop,
                    Duration::from_secs(DEFAULT_STOP_TIMEOUT),
                    false,
                ) {
                    log_line(mnt, &s.name, &format!("stop failed: {e}"));
                }
            }
        }
        set_state(mnt, &s.name, "stopped", "");
        log_line(mnt, &s.name, "stopped");
    }
    // Anything left from services no longer in the file.
    if let Ok(entries) = fs::read_dir(&dir) {
        for p in entries.flatten().map(|e| e.path()) {
            if p.extension().is_some_and(|e| e == "pid") {
                if let Some(name) = p.file_stem().and_then(|s| s.to_str()) {
                    stop_pid_file(mnt, name);
                }
            }
        }
    }
    n
}

fn stop_pid_file(mnt: &Path, name: &str) {
    let p = pid_file(mnt, name);
    let Some(pgid) = fs::read_to_string(&p)
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
    else {
        return;
    };
    kill_group(pgid, libc::SIGTERM);
    let start = Instant::now();
    while group_alive(pgid) && start.elapsed() < DAEMON_GRACE {
        std::thread::sleep(Duration::from_millis(200));
    }
    if group_alive(pgid) {
        kill_group(pgid, libc::SIGKILL);
    }
    let _ = fs::remove_file(p);
}

/// Restart: stop everything, then start again (in the background).
pub fn restart(mnt: &Path) {
    stop_all(mnt);
    let m = mnt.to_path_buf();
    std::thread::spawn(move || start_all(&m));
}

/// What the UI shows: every configured service with its state. `Err` when
/// the config file cannot be read.
pub fn status(mnt: &Path) -> Result<Vec<Status>> {
    let services = load(mnt)?;
    Ok(services
        .into_iter()
        .map(|s| {
            let (state, detail) =
                read_state(mnt, &s.name).unwrap_or_else(|| ("stopped".into(), String::new()));
            Status {
                name: s.name,
                state,
                detail,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_parses_to_nothing_and_its_services_parse_when_uncommented() {
        assert!(parse(EXAMPLE).unwrap().is_empty());
        let on: String = EXAMPLE
            .lines()
            .skip_while(|l| !l.starts_with("# [[service]]"))
            .map(|l| l.strip_prefix("# ").unwrap_or(l.trim_start_matches('#')))
            .collect::<Vec<_>>()
            .join("\n");
        let s = parse(&on).unwrap();
        assert_eq!(
            s.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            ["colima", "ollama", "stack"]
        );
        assert_eq!(s[0].stop.as_deref(), Some("colima stop"));
        assert!(s[1].stop.is_none());
    }

    #[test]
    fn the_ai_stack_example_parses() {
        let s = parse(include_str!("../../../examples/ai-stack/services.toml")).unwrap();
        assert_eq!(
            s.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            ["colima", "ollama", "stack"]
        );
        assert!(s[1].stop.is_none() && s[0].stop.is_some() && s[2].stop.is_some());
        let (_, links) =
            parse_all(include_str!("../../../examples/ai-stack/services.toml")).unwrap();
        assert_eq!(
            links.iter().map(|l| l.name.as_str()).collect::<Vec<_>>(),
            ["Open WebUI", "n8n"]
        );
    }

    #[test]
    fn links_must_be_local() {
        let ok = "[[link]]\nname = \"UI\"\nurl = \"http://127.0.0.1:3000\"\n";
        assert_eq!(parse_all(ok).unwrap().1[0].url, "http://127.0.0.1:3000");
        for bad in [
            "[[link]]\nname = \"x\"\nurl = \"https://example.com\"",
            "[[link]]\nname = \"\"\nurl = \"http://127.0.0.1\"",
            "[[link]]\nname = \"x\"\nurl = \"http://127.0.0.1\"\nextra = 1",
        ] {
            assert!(parse_all(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn bad_configs_are_refused() {
        for bad in [
            "[[service]]\nname = \"a/b\"\nstart = \"x\"",
            "[[service]]\nname = \"a\"\nstart = \"x\"\n[[service]]\nname = \"a\"\nstart = \"y\"",
            "[[service]]\nname = \"a\"\nstart = \" \"",
            "[[service]]\nname = \"a\"\nstart = \"x\"\nrestart = true",
            "not toml",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    fn ws() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let mnt = d.path().join("mnt");
        crate::workspace::prepare(&mnt).unwrap();
        (d, mnt)
    }

    fn state(mnt: &Path, n: &str) -> String {
        read_state(mnt, n).map(|s| s.0).unwrap_or_default()
    }

    #[test]
    fn daemons_and_job_pairs_start_in_order_and_stop_in_reverse() {
        let (_d, mnt) = ws();
        fs::write(
            config_path(&mnt),
            r#"
[[service]]
name = "engine"
start = 'echo up >> order; echo "$HOME" > home'
stop = "echo down >> order"
ready = "test -f order"

[[service]]
name = "server"
start = "echo serve >> order; exec sleep 60"
ready = "grep -q serve order"

[[service]]
name = "broken"
start = "exit 3"
stop = "true"
"#,
        )
        .unwrap();
        start_all(&mnt);
        assert_eq!(state(&mnt, "engine"), "running");
        assert_eq!(state(&mnt, "server"), "running");
        let (st, detail) = read_state(&mnt, "broken").unwrap();
        assert_eq!((st.as_str(), detail.as_str()), ("failed", "exit code 3"));
        let ws = crate::workspace::project_dir(&mnt);
        // HOME is inside the vault.
        assert_eq!(
            fs::read_to_string(ws.join("home")).unwrap().trim(),
            crate::workspace::home_dir(&mnt).to_string_lossy()
        );
        let pgid: i32 = fs::read_to_string(pid_file(&mnt, "server"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(group_alive(pgid));

        let s = status(&mnt).unwrap();
        assert_eq!(s.len(), 3);
        assert_eq!(s[1].state, "running");

        assert_eq!(stop_all(&mnt), 3);
        assert!(!group_alive(pgid), "daemon stopped");
        assert_eq!(
            fs::read_to_string(ws.join("order")).unwrap(),
            "up\nserve\ndown\n"
        );
        for n in ["engine", "server", "broken"] {
            assert_eq!(state(&mnt, n), "stopped");
        }
        assert!(log_path(&mnt, "server").is_file());
        // Nothing running any more: a second lock does nothing.
        assert_eq!(stop_all(&mnt), 0);
    }

    #[test]
    fn a_daemon_that_dies_is_reported() {
        let (_d, mnt) = ws();
        fs::write(
            config_path(&mnt),
            "[[service]]\nname = \"x\"\nstart = \"exit 7\"\n",
        )
        .unwrap();
        start_all(&mnt);
        let start = Instant::now();
        while state(&mnt, "x") != "exited" && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(read_state(&mnt, "x").unwrap().1, "exit code 7");
    }

    #[test]
    fn no_config_means_no_services() {
        let (_d, mnt) = ws();
        let _ = fs::remove_file(config_path(&mnt));
        start_all(&mnt);
        assert!(status(&mnt).unwrap().is_empty());
        assert_eq!(stop_all(&mnt), 0);
        write_example(&mnt).unwrap();
        assert!(status(&mnt).unwrap().is_empty());
    }
}

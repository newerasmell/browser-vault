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
    rc.push_str("export SHELL_SESSIONS_DISABLE=1 LESSHISTFILE=-\n");
    rc.push_str("cd \"$BV_WORKSPACE\" 2>/dev/null\n");
    std::fs::write(zdot.join(".zshrc"), rc)?;
    std::fs::write(
        zdot.join(".zshenv"),
        "export SHELL_SESSIONS_DISABLE=1\n[ -f \"$HOME/.zshenv\" ] && source \"$HOME/.zshenv\"\n",
    )?;
    let mut script =
        String::from("#!/bin/zsh\n# Workspace terminal (rewritten on every unlock).\n");
    for (k, v) in &env {
        script.push_str(&format!("export {k}={}\n", sh_quote(v)));
    }
    script.push_str("export SHELL_SESSIONS_DISABLE=1 LESSHISTFILE=-\n");
    script.push_str("cd \"$BV_WORKSPACE\"\nclear\nexec /bin/zsh -i\n");
    let cmd = shell_command(mnt);
    std::fs::create_dir_all(cmd.parent().unwrap_or(mnt))?;
    std::fs::write(&cmd, script)?;
    std::fs::set_permissions(&cmd, std::fs::Permissions::from_mode(0o700))?;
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
    let exe = Command::new("/bin/ps")
        .args(["-o", "comm=", "-p", &pid.to_string()])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    is_system_path(&exe)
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

/// Ask every process using the volume to quit (SIGTERM; shells and
/// editors save and exit), wait up to `grace`, then SIGKILL the rest, so
/// the volume can be detached. Returns how many were stopped.
pub fn close_users(mnt: &Path, grace: Duration) -> usize {
    let pids = users(mnt);
    for p in &pids {
        // SAFETY: plain kill(2) on PIDs lsof reported for this volume.
        unsafe {
            libc::kill(*p, libc::SIGTERM);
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
        // Idempotent.
        prepare(&mnt).unwrap();
    }
}

//! Records macOS keeps about this app that say nothing about vault
//! contents but show it was downloaded or that a vault's own app copy ran.
//! Everything here is best effort and never fails an operation.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// LaunchServices' download record (`com.apple.quarantine` events):
/// URL, referrer and time of every quarantined download.
fn quarantine_db(home: &Path) -> PathBuf {
    home.join("Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2")
}

/// URL fragment of this app's downloads (repository and build artifacts).
const DOWNLOAD_MARK: &str = "browser-vault";

/// Remove this app's download records (DMG / artifact zip) from the
/// quarantine events database. Other downloads are untouched.
pub fn scrub_download_records() {
    let Some(home) = std::env::var_os("HOME") else {
        return;
    };
    match scrub_download_records_in(&quarantine_db(Path::new(&home))) {
        Ok(0) => {}
        Ok(n) => crate::trace::emit(&format!("download records removed: {n}")),
        Err(e) => crate::trace::emit(&format!("download records not cleaned: {e}")),
    }
}

fn scrub_download_records_in(db: &Path) -> rusqlite::Result<usize> {
    if !db.is_file() {
        return Ok(0);
    }
    let c = rusqlite::Connection::open(db)?;
    c.busy_timeout(std::time::Duration::from_secs(2))?;
    let like = format!("%{DOWNLOAD_MARK}%");
    c.execute(
        "DELETE FROM LSQuarantineEvent WHERE \
         LSQuarantineDataURLString LIKE ?1 OR LSQuarantineOriginURLString LIKE ?1",
        [like],
    )
}

const LSREGISTER: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/\
LaunchServices.framework/Support/lsregister";

/// Drop LaunchServices' registration of each `.app` directly in `dir`
/// (a vault's own app copies, or bundles about to be trashed), so its
/// database does not keep their paths.
pub fn unregister_apps_in(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for app in entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "app"))
    {
        unregister_app(&app);
    }
}

pub fn unregister_app(app: &Path) {
    if !Path::new(LSREGISTER).is_file() {
        return;
    }
    let _ = Command::new(LSREGISTER)
        .arg("-u")
        .arg(app)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// The login shell Terminal runs a workspace's `shell.command` from records
/// `<vault path>/.bv/shell.command ; exit;` in the user's shell history
/// (`~/.zsh_history`, and Apple's per-window `~/.zsh_sessions`). Remove
/// exactly those lines, and the per-window files that held them. Other
/// history is untouched. Best effort.
pub fn scrub_shell_history() {
    let Some(home) = std::env::var_os("HOME") else {
        return;
    };
    let n = scrub_shell_history_in(Path::new(&home));
    if n > 0 {
        crate::trace::emit(&format!("shell history entries removed: {n}"));
    }
}

fn scrub_shell_history_in(home: &Path) -> usize {
    let mark = crate::workspace::SHELL_COMMAND_MARK.as_bytes();
    let mut n = 0;
    for f in [".zsh_history", ".bash_history"] {
        n += remove_lines(&home.join(f), mark);
    }
    for dir in [".zsh_sessions", ".bash_sessions"] {
        let Ok(entries) = std::fs::read_dir(home.join(dir)) else {
            continue;
        };
        for p in entries.flatten().map(|e| e.path()) {
            let name = p
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            let Some(session) = name
                .strip_suffix(".historynew")
                .or_else(|| name.strip_suffix(".history"))
            else {
                continue;
            };
            if std::fs::read(&p).is_ok_and(|b| contains(&b, mark)) {
                for ext in ["history", "historynew", "session"] {
                    let _ = std::fs::remove_file(p.with_file_name(format!("{session}.{ext}")));
                }
                n += 1;
            }
        }
    }
    n
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Rewrite `file` without the lines containing `mark` (atomically, same
/// permissions), under zsh's own `<file>.LOCK`. Returns how many went.
fn remove_lines(file: &Path, mark: &[u8]) -> usize {
    use std::io::Write;
    let Ok(data) = std::fs::read(file) else {
        return 0;
    };
    if !contains(&data, mark) {
        return 0;
    }
    let lock = PathBuf::from(format!("{}.LOCK", file.display()));
    let mut locked = false;
    for _ in 0..20 {
        if std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock)
            .is_ok()
        {
            locked = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if !locked {
        return 0;
    }
    let result = (|| -> std::io::Result<usize> {
        // Re-read under the lock: a shell may have appended meanwhile.
        let data = std::fs::read(file)?;
        let mut kept = Vec::with_capacity(data.len());
        let mut removed = 0;
        for line in data.split_inclusive(|b| *b == b'\n') {
            if contains(line, mark) {
                removed += 1;
            } else {
                kept.extend_from_slice(line);
            }
        }
        if removed == 0 {
            return Ok(0);
        }
        let tmp = PathBuf::from(format!("{}.bvtmp", file.display()));
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.set_permissions(std::fs::metadata(file)?.permissions())?;
            f.write_all(&kept)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, file)?;
        Ok(removed)
    })();
    let _ = std::fs::remove_file(&lock);
    result.unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_only_workspace_launches_from_shell_history() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let home = d.path();
        let hist = home.join(".zsh_history");
        std::fs::write(
            &hist,
            b": 1:0;ls\n/Users/x/Library/Application\\ Support/a.b/mnt/id/.bv/shell.command ; exit;\n\xa3odd\nfind ~\n",
        )
        .unwrap();
        std::fs::set_permissions(&hist, std::fs::Permissions::from_mode(0o600)).unwrap();
        let s = home.join(".zsh_sessions");
        std::fs::create_dir(&s).unwrap();
        std::fs::write(s.join("A.history"), "/m/.bv/shell.command ; exit;\n").unwrap();
        std::fs::write(s.join("A.session"), "echo Restored\n").unwrap();
        std::fs::write(s.join("B.history"), "ls\n").unwrap();
        std::fs::write(s.join("B.session"), "x").unwrap();
        std::fs::write(s.join("_expiration_check_timestamp"), "").unwrap();

        assert_eq!(scrub_shell_history_in(home), 2);
        assert_eq!(
            std::fs::read(&hist).unwrap(),
            b": 1:0;ls\n\xa3odd\nfind ~\n"
        );
        assert_eq!(
            std::fs::metadata(&hist).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!s.join("A.history").exists() && !s.join("A.session").exists());
        assert!(s.join("B.history").exists() && s.join("B.session").exists());
        assert!(!home.join(".zsh_history.LOCK").exists());
        // Nothing left: nothing rewritten.
        assert_eq!(scrub_shell_history_in(home), 0);
    }

    #[test]
    fn removes_only_this_apps_download_records() {
        let d = tempfile::tempdir().unwrap();
        let db = d.path().join("q.db");
        let c = rusqlite::Connection::open(&db).unwrap();
        c.execute_batch(
            "CREATE TABLE LSQuarantineEvent (LSQuarantineEventIdentifier TEXT, \
             LSQuarantineDataURLString TEXT, LSQuarantineOriginURLString TEXT);
             INSERT INTO LSQuarantineEvent VALUES ('1', 'https://x/blob/a.zip', \
             'https://github.com/someone/browser-vault/actions/runs/1');
             INSERT INTO LSQuarantineEvent VALUES ('2', 'https://brave.com/x.dmg', NULL);
             INSERT INTO LSQuarantineEvent VALUES ('3', 'https://h/browser-vault.dmg', NULL);",
        )
        .unwrap();
        drop(c);
        assert_eq!(scrub_download_records_in(&db).unwrap(), 2);
        let c = rusqlite::Connection::open(&db).unwrap();
        let left: Vec<String> = c
            .prepare("SELECT LSQuarantineEventIdentifier FROM LSQuarantineEvent")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(left, ["2"]);
        // No database: nothing to do.
        assert_eq!(
            scrub_download_records_in(&d.path().join("none")).unwrap(),
            0
        );
    }
}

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

/// Marks shorter than this are ignored: they could match unrelated lines.
const MIN_MARK: usize = 8;

/// Remove every mention of this app's store from places macOS and the
/// shell keep paths in plain text:
/// - the shell history (`~/.zsh_history`, `~/.bash_history`, Apple's
///   per-window `~/.zsh_sessions`): lines containing a mark — the login
///   shell Terminal runs a workspace's `shell.command` from records
///   `<vault path>/.bv/shell.command ; exit;`, and paths typed by hand
///   land there too. The per-window files holding them are deleted;
/// - the Finder's "Go to Folder" (`GoToField`, `GoToFieldHistory`).
///
/// `marks`: the store directory's name (e.g. the disguise's data folder);
/// [`crate::workspace::SHELL_COMMAND_MARK`] is always included. Other
/// history is untouched. Best effort.
pub fn scrub_paths(marks: &[&str]) {
    let Some(home) = std::env::var_os("HOME") else {
        return;
    };
    let marks = all_marks(marks);
    let n = scrub_shell_history_in(Path::new(&home), &marks);
    let f = scrub_finder_go_to(&marks);
    if n + f > 0 {
        crate::trace::emit(&format!("path traces removed: {n} history, {f} Finder"));
    }
}

fn all_marks(marks: &[&str]) -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = marks
        .iter()
        .filter(|m| m.len() >= MIN_MARK)
        .map(|m| m.as_bytes().to_vec())
        .collect();
    v.push(crate::workspace::SHELL_COMMAND_MARK.as_bytes().to_vec());
    v
}

fn contains_any(hay: &[u8], marks: &[Vec<u8>]) -> bool {
    marks.iter().any(|m| contains(hay, m))
}

const FINDER: &str = "com.apple.finder";

fn defaults(args: &[&str]) -> Option<Vec<u8>> {
    let out = Command::new("/usr/bin/defaults")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status.success().then_some(out.stdout)
}

/// Drop the store's paths from the Finder's "Go to Folder" field and list.
/// Through `defaults` (cfprefsd), so the running Finder sees the change.
fn scrub_finder_go_to(marks: &[Vec<u8>]) -> usize {
    if !Path::new("/usr/bin/defaults").is_file() {
        return 0;
    }
    let Some(xml) = defaults(&["export", FINDER, "-"]) else {
        return 0;
    };
    let (field, history) = go_to_entries(&xml);
    let mut n = 0;
    if field
        .as_deref()
        .is_some_and(|f| contains_any(f.as_bytes(), marks))
        && defaults(&["delete", FINDER, "GoToField"]).is_some()
    {
        n += 1;
    }
    if let Some(list) = history {
        let kept: Vec<&String> = list
            .iter()
            .filter(|p| !contains_any(p.as_bytes(), marks))
            .collect();
        if kept.len() != list.len() {
            let mut args = vec!["write", FINDER, "GoToFieldHistory", "-array"];
            args.extend(kept.iter().map(|s| s.as_str()));
            if defaults(&args).is_some() {
                n += list.len() - kept.len();
            }
        }
    }
    n
}

/// `GoToField` and `GoToFieldHistory` from the Finder's exported settings.
fn go_to_entries(xml: &[u8]) -> (Option<String>, Option<Vec<String>>) {
    let Ok(plist::Value::Dictionary(d)) = plist::Value::from_reader(std::io::Cursor::new(xml))
    else {
        return (None, None);
    };
    let field = d
        .get("GoToField")
        .and_then(|v| v.as_string())
        .map(str::to_string);
    let history = d
        .get("GoToFieldHistory")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_string().map(str::to_string))
                .collect()
        });
    (field, history)
}

fn scrub_shell_history_in(home: &Path, marks: &[Vec<u8>]) -> usize {
    let mut n = 0;
    for f in [".zsh_history", ".bash_history"] {
        n += remove_lines(&home.join(f), marks);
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
            if std::fs::read(&p).is_ok_and(|b| contains_any(&b, marks)) {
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

/// Rewrite `file` without the lines containing a mark (atomically, same
/// permissions), under zsh's own `<file>.LOCK`. Returns how many went.
fn remove_lines(file: &Path, marks: &[Vec<u8>]) -> usize {
    use std::io::Write;
    let Ok(data) = std::fs::read(file) else {
        return 0;
    };
    if !contains_any(&data, marks) {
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
            if contains_any(line, marks) {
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
            b": 1:0;ls\n/Users/x/Library/Application\\ Support/a.b/mnt/id/.bv/shell.command ; exit;\n\xa3odd\ncd ~/Library/Application\\ Support/com.example.data/mnt\nfind ~\n",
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

        let marks = all_marks(&["com.example.data", "short"]);
        assert_eq!(marks.len(), 2, "short marks are ignored");
        std::fs::write(s.join("C.historynew"), "ls com.example.data\n").unwrap();
        assert_eq!(scrub_shell_history_in(home, &marks), 4);
        assert!(!s.join("C.historynew").exists());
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
        assert_eq!(scrub_shell_history_in(home, &marks), 0);
    }

    #[test]
    fn finder_go_to_entries_are_read() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>GoToField</key><string>~/Library/Application Support/com.example.data/mnt/x/</string>
<key>GoToFieldHistory</key><array><string>/Users/u/Library/Application Support/com.example.data/mnt/x</string><string>/Users/u/Parallels</string></array>
<key>Other</key><integer>1</integer>
</dict></plist>"#;
        let (field, hist) = go_to_entries(xml);
        let marks = all_marks(&["com.example.data"]);
        assert!(contains_any(field.unwrap().as_bytes(), &marks));
        let hist = hist.unwrap();
        assert_eq!(hist.len(), 2);
        assert!(!contains_any(hist[1].as_bytes(), &marks));
        assert_eq!(go_to_entries(b"junk"), (None, None));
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

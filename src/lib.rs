//! A local diagnostics log for desktop apps, so a bug report carries facts. Nothing is ever sent anywhere.
//!
//! - Lines go to `diagnostics.log` in the folder you give, rotated by size: 5 files of 1 MB at most.
//! - A line: `2026-10-30T12:34:56.789Z WARN update check failed | the raw error`. Before the bar, your own words; after
//!   it, whatever the error said, which [`Entry::show`] leaves out unless the user agrees to share details.
//! - Secrets (tokens, keys, cookies, URL queries, emails) are redacted before the disk, whatever the caller passes.
//! - A dedicated thread writes, so a slow disk never holds up the caller. A log that fails never takes the app down.
//! - A panic lands in the file; [`mark_running`] finds a run that ended without closing (a native crash, a kill).

mod file;
mod redact;

pub use file::{Entry, bytes, recent, tail};
pub use redact::{Who, redact, redact_paths, redact_secrets};

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }

    /// `info`, `warn` / `warning`, `error`, any case. Anything else: none.
    pub fn from_word(word: &str) -> Option<Level> {
        match word.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Level::Info),
            "warn" | "warning" => Some(Level::Warn),
            "error" => Some(Level::Error),
            _ => None,
        }
    }
}

enum Job {
    Line(String),
    /// Answered once every line queued before it is written.
    Flush(Sender<()>),
    /// Every file gone; answered with the bytes freed.
    Clear(Sender<u64>),
}

static QUEUE: OnceLock<Sender<Job>> = OnceLock::new();
const WRITER: &str = "diag-log";

/// Starts the log in `dir` (the app's data folder) and keeps panics in it. Call it first: lines logged before only
/// go to stderr. Nothing is opened until the first line. False if it was already started or its thread couldn't start.
pub fn init(dir: impl Into<PathBuf>) -> bool {
    if QUEUE.get().is_some() {
        return false;
    }
    let (tx, rx) = channel::<Job>();
    let dir = dir.into();
    let spawned = std::thread::Builder::new()
        .name(WRITER.into())
        .spawn(move || {
            let mut file = file::Log::new(dir);
            for job in rx {
                match job {
                    Job::Line(line) => {
                        let _ = file.append(&line);
                    }
                    Job::Flush(done) => {
                        let _ = done.send(());
                    }
                    Job::Clear(done) => {
                        let _ = done.send(file.clear());
                    }
                }
            }
        });
    if spawned.is_err() || QUEUE.set(tx).is_err() {
        return false;
    }
    keep_panics();
    true
}

/// A panic anywhere lands in the log (thread, place, message), then the previous hook runs as before.
fn keep_panics() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("unnamed");
        let place = info
            .location()
            .map(|l| format!(" at {}:{}", l.file(), l.line()))
            .unwrap_or_default();
        let payload = info.payload();
        let said = payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        log(
            Level::Error,
            "panic",
            &format!("thread '{name}' panicked{place}"),
            &said,
        );
        // The process may end right after: the line is on disk first. The writer can't wait for itself.
        if name != WRITER {
            flush();
        }
        previous(info);
    }));
}

/// `area`: one word (`update`, `network`…). `message`: your own words, no names, titles or paths of the user.
/// `detail`: whatever the error said, left out of a shared line unless the user agrees. Secrets are redacted from both.
pub fn log(level: Level, area: &str, message: &str, detail: &str) {
    let line = file::format_line(
        &file::timestamp(SystemTime::now()),
        level,
        area,
        message,
        detail,
    );
    // Debug builds print it too, the terminal is where the developer looks; so does a log that never started.
    if cfg!(debug_assertions) || QUEUE.get().is_none() {
        let _ = writeln!(std::io::stderr(), "{line}");
    }
    if let Some(queue) = QUEUE.get() {
        let _ = queue.send(Job::Line(line));
    }
}

pub fn info(area: &str, message: &str, detail: &str) {
    log(Level::Info, area, message, detail);
}

pub fn warn(area: &str, message: &str, detail: &str) {
    log(Level::Warn, area, message, detail);
}

pub fn error(area: &str, message: &str, detail: &str) {
    log(Level::Error, area, message, detail);
}

/// Waits (1.5 s at most) until every queued line is in the file: before reading the log, before the process ends.
pub fn flush() {
    let Some(queue) = QUEUE.get() else { return };
    let (done, wait) = channel();
    if queue.send(Job::Flush(done)).is_ok() {
        let _ = wait.recv_timeout(Duration::from_millis(1500));
    }
}

/// Empties the log (lines queued before are written first, then go too). Bytes freed.
pub fn clear() -> u64 {
    let Some(queue) = QUEUE.get() else { return 0 };
    let (done, wait) = channel();
    if queue.send(Job::Clear(done)).is_err() {
        return 0;
    }
    wait.recv_timeout(Duration::from_secs(5)).unwrap_or(0)
}

/// Left in `dir` while the app runs, gone at a clean exit.
const RUNNING: &str = "diagnostics.running";

/// This run starts, `version` kept in a marker file. Returns the previous run's version when that run never called
/// [`mark_closed`]: it ended in a native crash, a kill or a shutdown, which no panic hook sees.
pub fn mark_running(dir: &Path, version: &str) -> Option<String> {
    let marker = dir.join(RUNNING);
    let left = fs::read_to_string(&marker)
        .ok()
        .map(|v| v.trim().chars().take(40).collect());
    let _ = fs::create_dir_all(dir).and_then(|_| fs::write(&marker, version));
    left
}

/// A clean exit: the next start finds nothing.
pub fn mark_closed(dir: &Path) {
    let _ = fs::remove_file(dir.join(RUNNING));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_read_from_words() {
        assert_eq!(Level::from_word(" Warning "), Some(Level::Warn));
        assert_eq!(Level::from_word("ERROR"), Some(Level::Error));
        assert_eq!(Level::from_word("loud"), None);
        assert!(Level::Error > Level::Warn && Level::Warn > Level::Info);
    }

    #[test]
    fn lines_secrets_and_panics_through_the_writer() {
        let dir = tempfile::tempdir().unwrap();
        assert!(init(dir.path()));
        assert!(!init(dir.path()), "started once");
        error(
            "test",
            "forced error token=SECRETTOKEN",
            "its detail Authorization: Bearer SECRETBEARER123",
        );
        let _ = std::thread::Builder::new()
            .name("boom-thread".into())
            .spawn(|| panic!("kaboom"))
            .unwrap()
            .join();
        flush();
        let raw = fs::read_to_string(dir.path().join("diagnostics.log")).unwrap();
        assert!(!raw.contains("SECRET"), "{raw}");
        let all = recent(dir.path(), |_| true, 50);
        assert!(
            all.iter().any(|e| e.level == Level::Error
                && e.area == "test"
                && e.message == "forced error token=<redacted>"),
            "{all:?}"
        );
        let panic = all
            .iter()
            .find(|e| e.area == "panic")
            .expect("the panic is in the log");
        assert!(
            panic.message.contains("boom-thread") && panic.message.contains("lib.rs"),
            "{panic:?}"
        );
        assert_eq!(panic.detail.as_deref(), Some("kaboom"));
        assert_eq!(clear(), raw.len() as u64);
        assert_eq!(bytes(dir.path()), 0);
    }

    #[test]
    fn a_run_that_never_closed_is_found_at_the_next_start() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(mark_running(dir.path(), "1.0.1"), None);
        // Killed: no mark_closed.
        assert_eq!(mark_running(dir.path(), "1.0.2").as_deref(), Some("1.0.1"));
        mark_closed(dir.path());
        assert_eq!(mark_running(dir.path(), "1.0.3"), None);
    }
}

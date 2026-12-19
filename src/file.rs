use crate::Level;
use crate::redact::{Who, redact, redact_secrets};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// The file written now. Older ones: `diagnostics.log.1` (newest) to `.4`.
const FILE: &str = "diagnostics.log";
/// One file's size, and how many rotate: 5 MB on disk at most.
const MAX_BYTES: u64 = 1 << 20;
const FILES: usize = 5;
/// Longest message and detail (chars): a line stays far below a file.
const MAX_MESSAGE: usize = 400;
const MAX_DETAIL: usize = 1600;
/// Between a message and its detail.
const BAR: &str = " | ";

/// ISO 8601 in UTC with milliseconds: `2026-10-30T12:34:56.789Z`.
pub(crate) fn timestamp(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, day) = civil(days);
    format!(
        "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60,
        d.subsec_millis()
    )
}

/// Days since 1970-01-01 → (year, month, day), Gregorian (Hinnant's civil_from_days).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// `text` cut to `max` chars, an ellipsis at the cut.
fn cut(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut s: String = text.chars().take(max.saturating_sub(1)).collect();
    s.push('…');
    s
}

/// One line whatever the text holds: lines joined with " / ", control characters as spaces, cut.
fn one_line(text: &str, max: usize) -> String {
    let joined = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" / ");
    cut(
        &joined
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>(),
        max,
    )
}

/// The area as one lowercase word (`update`, `sync`…), 16 chars at most.
fn area_word(area: &str) -> String {
    let word: String = area
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(16)
        .collect();
    if word.is_empty() {
        "app".into()
    } else {
        word.to_ascii_lowercase()
    }
}

/// One log line, without its newline. Secrets are redacted here, so no caller can forget: the file never holds them.
pub(crate) fn format_line(
    time: &str,
    level: Level,
    area: &str,
    message: &str,
    detail: &str,
) -> String {
    // The bar splits a line when read back: none in the message.
    let message = one_line(&redact_secrets(message), MAX_MESSAGE).replace('|', "/");
    let detail = one_line(&redact_secrets(detail), MAX_DETAIL);
    let mut line = format!("{time} {} {} {message}", level.as_str(), area_word(area));
    if !detail.is_empty() {
        line.push_str(BAR);
        line.push_str(&detail);
    }
    line
}

/// A line read back from the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// ISO 8601 in UTC: `2026-10-30T12:34:56.789Z`.
    pub time: String,
    pub level: Level,
    pub area: String,
    pub message: String,
    pub detail: Option<String>,
}

impl Entry {
    /// The line as the user may share it. Without `details`, the detail is left out and the message loses the user's
    /// folder and name too. Secrets were never written.
    pub fn show(&self, details: bool, who: &Who) -> String {
        let head = format!("{} {} {}", self.time, self.level.as_str(), self.area);
        match (&self.detail, details) {
            (Some(d), true) => format!(
                "{head} {} | {}",
                redact_secrets(&self.message),
                redact_secrets(d)
            ),
            (Some(_), false) => format!("{head} {} [details left out]", redact(&self.message, who)),
            (None, true) => format!("{head} {}", redact_secrets(&self.message)),
            (None, false) => format!("{head} {}", redact(&self.message, who)),
        }
    }
}

/// None for anything that isn't a line written by `format_line` (a cut one, a foreign one).
fn parse_line(line: &str) -> Option<Entry> {
    let mut parts = line.trim_end().splitn(4, ' ');
    let time = parts.next().filter(|t| t.len() == 24 && t.ends_with('Z'))?;
    let level = Level::from_word(parts.next()?)?;
    let area = parts.next()?;
    let rest = parts.next().unwrap_or("");
    let (message, detail) = match rest.split_once(BAR) {
        Some((m, d)) => (m, Some(d.to_string())),
        None => (rest, None),
    };
    Some(Entry {
        time: time.into(),
        level,
        area: area.into(),
        message: message.into(),
        detail,
    })
}

fn file_path(dir: &Path, n: usize) -> PathBuf {
    if n == 0 {
        dir.join(FILE)
    } else {
        dir.join(format!("{FILE}.{n}"))
    }
}

/// Size-rotating writer: `diagnostics.log` grows to `max` bytes, then becomes `.1` (`.1` → `.2`…), the oldest goes.
/// Opened on the first line, not before: nothing touches the disk at startup.
pub(crate) struct Log {
    dir: PathBuf,
    max: u64,
    files: usize,
    open: Option<(fs::File, u64)>,
}

impl Log {
    /// 5 files of 1 MB.
    pub(crate) fn new(dir: impl Into<PathBuf>) -> Log {
        Log::with_limits(dir, MAX_BYTES, FILES)
    }

    pub(crate) fn with_limits(dir: impl Into<PathBuf>, max: u64, files: usize) -> Log {
        Log {
            dir: dir.into(),
            max: max.max(2),
            files: files.max(1),
            open: None,
        }
    }

    /// Adds a line. One that wouldn't fit moves the file to `.1` first; a line longer than a file is cut. Nothing is
    /// written past the limit, whatever fails (a full disk, a locked file).
    pub(crate) fn append(&mut self, line: &str) -> io::Result<()> {
        let line = line.trim_end_matches(['\r', '\n']);
        let mut end = line.len().min(self.max as usize - 1);
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        let mut bytes = line.as_bytes()[..end].to_vec();
        bytes.push(b'\n');
        let size = self.size()?;
        if size > 0 && size + bytes.len() as u64 > self.max {
            self.rotate()?;
        }
        let (file, size) = self
            .open
            .as_mut()
            .ok_or_else(|| io::Error::other("log closed"))?;
        file.write_all(&bytes)?;
        *size += bytes.len() as u64;
        Ok(())
    }

    /// Size of the file being written, opened if it isn't yet. A file already over the limit (left by something else)
    /// starts over: the limit holds for everything this writer touches.
    fn size(&mut self) -> io::Result<u64> {
        if let Some((_, size)) = &self.open {
            return Ok(*size);
        }
        fs::create_dir_all(&self.dir)?;
        let path = file_path(&self.dir, 0);
        if fs::metadata(&path).is_ok_and(|m| m.len() > self.max) {
            fs::File::create(&path)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let size = file.metadata()?.len();
        self.open = Some((file, size));
        Ok(size)
    }

    fn rotate(&mut self) -> io::Result<()> {
        // Closed first: Windows can't move a file this writer holds.
        self.open = None;
        if self.files == 1 {
            fs::File::create(file_path(&self.dir, 0))?;
        } else {
            let _ = fs::remove_file(file_path(&self.dir, self.files - 1));
            for n in (0..self.files - 1).rev() {
                let from = file_path(&self.dir, n);
                if from.exists() {
                    fs::rename(&from, file_path(&self.dir, n + 1))?;
                }
            }
        }
        self.size().map(|_| ())
    }

    /// Every file gone; the next line starts a new one. Bytes freed.
    pub(crate) fn clear(&mut self) -> u64 {
        // Closed first: Windows keeps the name of a file still open.
        self.open = None;
        (0..self.files)
            .map(|n| file_path(&self.dir, n))
            .filter_map(|p| {
                fs::metadata(&p)
                    .ok()
                    .map(|m| m.len())
                    .filter(|_| fs::remove_file(&p).is_ok())
            })
            .sum()
    }
}

/// Bytes the log's files take in `dir`.
pub fn bytes(dir: &Path) -> u64 {
    (0..FILES)
        .map(|n| fs::metadata(file_path(dir, n)).map_or(0, |m| m.len()))
        .sum()
}

/// Every entry, newest first. A file is read only once the newer ones are used up.
fn newest_first(dir: &Path) -> impl Iterator<Item = Entry> + '_ {
    (0..FILES)
        .filter_map(move |n| fs::read(file_path(dir, n)).ok())
        .flat_map(|bytes| {
            String::from_utf8_lossy(&bytes)
                .lines()
                .rev()
                .filter_map(parse_line)
                .collect::<Vec<_>>()
        })
}

/// The newest `n` entries in `dir` that `want` accepts, oldest first. A long log costs only what was asked.
pub fn recent(dir: &Path, want: impl Fn(&Entry) -> bool, n: usize) -> Vec<Entry> {
    let mut out: Vec<Entry> = newest_first(dir)
        .filter(|entry| want(entry))
        .take(n)
        .collect();
    out.reverse();
    out
}

/// The newest lines in `dir` as `render` shows them, oldest first, whole, within `budget` bytes (their newlines
/// included); true when some were left out. A line too long on its own is left out, the older ones still come.
pub fn tail(dir: &Path, budget: usize, render: impl Fn(&Entry) -> String) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let (mut left, mut cut) = (budget, false);
    for entry in newest_first(dir) {
        let line = render(&entry);
        let size = line.len() + 1;
        if size <= left {
            left -= size;
            out.push(line);
            continue;
        }
        cut = true;
        if size <= budget {
            break;
        }
    }
    out.reverse();
    (out, cut)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const T: &str = "2026-10-30T12:00:00.000Z";

    fn at(secs: u64, ms: u32) -> SystemTime {
        UNIX_EPOCH + Duration::new(secs, ms * 1_000_000)
    }

    fn sizes(dir: &Path) -> Vec<u64> {
        (0..FILES)
            .filter_map(|n| fs::metadata(file_path(dir, n)).ok())
            .map(|m| m.len())
            .collect()
    }

    #[test]
    fn rotation_keeps_the_newest_and_never_passes_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = Log::with_limits(dir.path(), 200, 3);
        for i in 0..120 {
            log.append(&format!(
                "line {i:03} with enough padding to fill a file fast"
            ))
            .unwrap();
            let s = sizes(dir.path());
            assert!(s.len() <= 3, "{} files after line {i}", s.len());
            assert!(s.iter().all(|n| *n <= 200), "{s:?} after line {i}");
        }
        let read = |n| fs::read_to_string(file_path(dir.path(), n)).unwrap();
        assert!(read(0).contains("line 119"));
        let all = [read(2), read(1), read(0)].concat();
        let numbers: Vec<u32> = all.lines().map(|l| l[5..8].parse().unwrap()).collect();
        assert!(
            numbers.windows(2).all(|w| w[1] == w[0] + 1),
            "oldest to newest, no gap: {numbers:?}"
        );
        assert!(!all.contains("line 000"));
        assert!(!file_path(dir.path(), 3).exists());
    }

    #[test]
    fn the_real_limits_hold_over_a_flood() {
        assert_eq!(MAX_BYTES * FILES as u64, 5 << 20);
        let dir = tempfile::tempdir().unwrap();
        let mut log = Log::new(dir.path());
        let line = format_line(
            T,
            Level::Error,
            "test",
            &"x ".repeat(190),
            &"detail ".repeat(200),
        );
        // About 1.6 KB each, 9000 of them: 14 MB through a 5 MB window.
        for _ in 0..9000 {
            log.append(&line).unwrap();
        }
        let s = sizes(dir.path());
        assert_eq!(s.len(), FILES);
        assert!(s.iter().all(|n| *n <= MAX_BYTES), "{s:?}");
        assert!(s.iter().sum::<u64>() <= 5 << 20);
    }

    #[test]
    fn clearing_removes_every_file_even_the_open_one_and_writing_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = Log::with_limits(dir.path(), 200, 3);
        for i in 0..20 {
            log.append(&format!(
                "line {i:03} with enough padding to fill a file fast"
            ))
            .unwrap();
        }
        let held = bytes(dir.path());
        assert!(held > 200, "{held}");
        assert_eq!(log.clear(), held);
        assert_eq!(bytes(dir.path()), 0);
        log.append("after").unwrap();
        assert_eq!(
            fs::read_to_string(file_path(dir.path(), 0)).unwrap(),
            "after\n"
        );
    }

    #[test]
    fn a_line_longer_than_a_file_is_cut_and_a_file_left_over_the_limit_starts_over() {
        let dir = tempfile::tempdir().unwrap();
        Log::with_limits(dir.path(), 50, 2)
            .append(&"é".repeat(200))
            .unwrap();
        let text = fs::read_to_string(file_path(dir.path(), 0)).unwrap();
        assert!(
            text.len() <= 50 && text.ends_with('\n'),
            "{} bytes",
            text.len()
        );
        fs::write(file_path(dir.path(), 0), "x".repeat(500)).unwrap();
        Log::with_limits(dir.path(), 100, 2)
            .append("fresh")
            .unwrap();
        assert_eq!(
            fs::read_to_string(file_path(dir.path(), 0)).unwrap(),
            "fresh\n"
        );
    }

    #[test]
    fn one_file_keeps_only_itself_and_a_new_run_goes_on_in_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = Log::with_limits(dir.path(), 30, 1);
        for i in 0..20 {
            log.append(&format!("line {i}")).unwrap();
        }
        assert_eq!(sizes(dir.path()).len(), 1);
        assert!(
            fs::read_to_string(file_path(dir.path(), 0))
                .unwrap()
                .contains("line 19")
        );
        let other = tempfile::tempdir().unwrap();
        Log::new(other.path()).append("first run").unwrap();
        Log::new(other.path()).append("second run").unwrap();
        assert_eq!(
            fs::read_to_string(file_path(other.path(), 0)).unwrap(),
            "first run\nsecond run\n"
        );
    }

    #[test]
    fn time_is_iso_in_utc() {
        assert_eq!(timestamp(at(0, 0)), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            timestamp(at(1_700_000_000, 123)),
            "2023-11-14T22:13:20.123Z"
        );
        assert_eq!(
            timestamp(at(951_782_400, 0)),
            "2000-02-29T00:00:00.000Z",
            "leap day"
        );
        assert_eq!(
            timestamp(at(4_102_444_799, 999)),
            "2099-12-31T23:59:59.999Z"
        );
    }

    #[test]
    fn a_line_reads_back_whatever_it_held() {
        let line = format_line(
            "2026-10-30T12:34:56.789Z",
            Level::Warn,
            "Update",
            "check | failed\nsecond line",
            "boom\r\nat x",
        );
        assert!(!line.contains('\n') && !line.contains('\r'));
        let e = parse_line(&line).unwrap();
        assert_eq!(
            (e.level, e.area.as_str(), e.message.as_str()),
            (Level::Warn, "update", "check / failed / second line")
        );
        assert_eq!(e.detail.as_deref(), Some("boom / at x"));
        let plain = parse_line(&format_line(T, Level::Info, "app", "started 1.0.0", "")).unwrap();
        assert_eq!(
            (plain.message.as_str(), plain.detail),
            ("started 1.0.0", None)
        );
        assert!(parse_line("not a log line").is_none());
        assert!(parse_line("2026-10-30T12:34:56.789Z LOUD app x").is_none());
    }

    #[test]
    fn long_texts_are_cut_and_areas_are_one_word() {
        let line = format_line(
            T,
            Level::Error,
            "Net work!!",
            &"m".repeat(1000),
            &"d".repeat(5000),
        );
        assert!(line.len() < 2100, "{} bytes", line.len());
        let e = parse_line(&line).unwrap();
        assert_eq!(e.area, "network");
        assert!(e.message.ends_with('…') && e.detail.unwrap().ends_with('…'));
        assert_eq!(
            parse_line(&format_line(T, Level::Info, "!!", "x", ""))
                .unwrap()
                .area,
            "app"
        );
    }

    #[test]
    fn secrets_never_reach_a_line() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let texts = [
            "error sending request for url (https://accounts.example.com/token?code=SECRETCODE123&state=abc)".to_string(),
            "GET http://127.0.0.1:5173/callback?code=SECRETCODE123#frag".to_string(),
            "Authorization: Bearer abcdef123456SECRET".to_string(),
            format!("token {jwt}"),
            "Cookie: SID=SECRETSID; HSID=SECRETHSID; other=SECRET".to_string(),
            "refused SAPISID=SECRETSAPISID and __Secure-1PSID=SECRETPSID".to_string(),
            r#"{"access_token":"SECRETACCESS","refresh_token":"SECRETREFRESH","client_secret":"SECRETCLIENT"}"#.to_string(),
            "password=SECRETPASS api_key: SECRETKEY".to_string(),
            "x-api-key: sk-proj-SECRET4f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3".to_string(),
            "signed in as jane.doe@example.com".to_string(),
            "id a1b2c3d4e5f6a7b8c9d0a1b2c3d4e5f6 hash".to_string(),
            // A "(" in the path, and in the query: the whole query goes either way.
            "GET https://host.test/a(1)/b?code=SECRETCODE&state=SECRETSTATE".to_string(),
            "GET https://host.test/s?q=My%20Search%20(Second%20Try)%20Words&sig=SECRETSIG".to_string(),
            // Cookies and keys in JSON, plain, escaped by Debug, or in a field of its own.
            r#"{"cookie":"PREF=SECRETPREF; NID=SECRETNID"}"#.to_string(),
            r#"{"Set-Cookie": "PREF=SECRETPREF; a=\"SECRETQUOTED\"", "ok": 1}"#.to_string(),
            format!("{:?}", r#"{"access_token":"SECRETSHORT","cookie":"PREF=SECRETPREF"}"#),
            format!("{:?}", r#"{"api_key": "SECRETSHORT"}"#),
        ];
        for t in texts {
            for line in [
                format_line(T, Level::Error, "x", &t, ""),
                format_line(T, Level::Error, "x", "m", &t),
            ] {
                assert!(
                    !line.contains("SECRET")
                        && !line.contains("jane.doe")
                        && !line.contains("a1b2c3d4e5f6")
                        && !line.contains("eyJ"),
                    "{t} -> {line}"
                );
            }
        }
        // What isn't secret stays: the host and path of a URL, short ids, words.
        let kept = redact_secrets(
            "GET https://api.example.com/v1/items?key=K failed for item dQw4w9WgXcQ: token expired",
        );
        assert!(
            kept.contains("https://api.example.com/v1/items?<redacted>")
                && kept.contains("dQw4w9WgXcQ")
                && kept.contains("token expired"),
            "{kept}"
        );
        assert_eq!(
            redact_secrets("a-long-name-made-only-of-letters-and-dashes-without-digits"),
            "a-long-name-made-only-of-letters-and-dashes-without-digits"
        );
    }

    #[test]
    fn a_shared_line_leaves_out_details_and_the_users_traces() {
        let who = Who {
            profile: Some(r"C:\Users\Jane Doe".into()),
            user: Some("Jane".into()),
        };
        let line = format_line(
            T,
            Level::Error,
            "forced",
            r"can't read C:\Users\Jane Doe\notes.txt",
            r"C:\Users\Jane Doe\Secret Notes.txt token=SECRETTOKEN me@mail.com",
        );
        let e = parse_line(&line).unwrap();
        let safe = e.show(false, &who);
        assert_eq!(
            safe,
            format!(r"{T} ERROR forced can't read %USERPROFILE%\notes.txt [details left out]")
        );
        let full = e.show(true, &who);
        assert!(
            full.contains(r"C:\Users\Jane Doe\Secret Notes.txt"),
            "{full}"
        );
        assert!(
            !full.contains("SECRETTOKEN") && !full.contains("me@mail.com"),
            "secrets stay out even with details: {full}"
        );
    }

    #[test]
    fn recent_and_tail_read_across_files_newest_kept() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = Log::with_limits(dir.path(), 300, 3);
        for i in 0..40 {
            log.append(&format_line(
                T,
                if i % 4 == 0 {
                    Level::Error
                } else {
                    Level::Info
                },
                "n",
                &i.to_string(),
                "",
            ))
            .unwrap();
        }
        let errors = recent(dir.path(), |e| e.level == Level::Error, 3);
        assert_eq!(
            errors
                .iter()
                .map(|e| e.message.as_str())
                .collect::<Vec<_>>(),
            ["28", "32", "36"]
        );
        let numbers: Vec<u32> = recent(dir.path(), |_| true, usize::MAX)
            .iter()
            .map(|e| e.message.parse().unwrap())
            .collect();
        assert!(
            numbers.len() < 40
                && numbers.windows(2).all(|w| w[1] == w[0] + 1)
                && numbers.last() == Some(&39),
            "{numbers:?}"
        );
        // Whole lines within the budget; one too long on its own is left out, the older ones still come.
        let (lines, cut) = tail(dir.path(), 9, |e| {
            if e.message == "39" {
                "y".repeat(50)
            } else {
                e.message.clone()
            }
        });
        assert!(cut && lines == ["36", "37", "38"], "{lines:?}");
        assert_eq!(
            tail(tempfile::tempdir().unwrap().path(), 100, |e| e
                .message
                .clone()),
            (vec![], false)
        );
    }
}

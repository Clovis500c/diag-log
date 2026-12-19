use regex::{Captures, Regex};
use std::sync::LazyLock;

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid regex")
}

// A URL's query and fragment: they carry codes, tokens and search words. Path and query run to a space or a quote,
// parentheses included ("a(1)/b"): one that stopped at a "(" left the rest in the file.
static URL_QUERY: LazyLock<Regex> =
    LazyLock::new(|| re(r##"(?i)\b([a-z][a-z0-9+.-]{1,15}://[^\s?#"']+)[?#][^\s"']*"##));
static BEARER: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}"));
// A JSON web token whole: its payload holds ids and emails.
static JWT: LazyLock<Regex> =
    LazyLock::new(|| re(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?"));
// A cookie header: the rest of the line. A JSON field, plain or escaped (`\"cookie\":\"…\"`): up to its closing quote.
static COOKIE: LazyLock<Regex> = LazyLock::new(|| {
    re(r##"(?i)\b((?:set-)?cookie\\?"?\s*[:=][ \t]*)(?:(\\?")(?:\\.|[^"\\\r\n])*|[^\r\n]*)"##)
});
// Common session cookies by name, wherever they show up.
static COOKIE_NAME: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\b(sapisid|apisid|ssid|hsid|sid|sidcc|login_info|visitor_info1_live|ysc|__secure-[a-z0-9_-]+|__host-[a-z0-9_-]+)\s*=\s*[^\s;,]+",
    )
});
static KEY_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r##"(?i)\b([a-z0-9_-]*(?:token|secret|password|passwd|api[_-]?key|authorization|session[_-]?id|signature))\b(\\?"?\s*[:=]\s*\\?"?)[^\s"',;&}]{3,}"##,
    )
});
static EMAIL: LazyLock<Regex> =
    LazyLock::new(|| re(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"));
// Long runs of letters and digits: keys, hashes, session ids.
static OPAQUE: LazyLock<Regex> = LazyLock::new(|| re(r"[A-Za-z0-9_+-]{32,}"));
// A Windows user folder, whoever it is: `C:\Users\jane`, `C:/Users/jane`, `\\?\C:\Users\jane`.
static USER_DIR: LazyLock<Regex> =
    LazyLock::new(|| re(r##"(?i)(?:\\\\\?\\)?[a-z]:[\\/]+users[\\/]+[^\\/\s"'<>|:*?]+"##));

/// What a matched URL ends with that isn't its own: a full stop, or the closing mark of an outer "(url)" (one with its
/// opening mark inside the URL, as in "a(1)", is part of it). Those stay when the query goes.
fn url_tail(url: &str) -> &str {
    let mut end = url.len();
    while let Some(last) = url[..end].chars().next_back() {
        let open = match last {
            ')' => Some('('),
            ']' => Some('['),
            '}' => Some('{'),
            '>' => Some('<'),
            '.' | ',' | ';' | ':' | '!' | '\\' => None,
            _ => break,
        };
        if let Some(open) = open {
            let head = &url[..end];
            if head.matches(last).count() <= head.matches(open).count() {
                break;
            }
        }
        end -= last.len_utf8();
    }
    &url[end..]
}

/// The text without what must never be kept or shown: URL queries and fragments, bearer tokens, JSON web tokens,
/// cookies, `token=…` style values, emails, long opaque strings. Every line goes through it before the file.
pub fn redact_secrets(text: &str) -> String {
    let s = URL_QUERY.replace_all(text, |c: &Captures| {
        format!("{}?<redacted>{}", &c[1], url_tail(&c[0]))
    });
    let s = BEARER.replace_all(&s, "$1 <redacted>");
    let s = JWT.replace_all(&s, "<redacted>");
    let s = COOKIE.replace_all(&s, "$1$2<redacted>");
    let s = COOKIE_NAME.replace_all(&s, "$1=<redacted>");
    let s = KEY_VALUE.replace_all(&s, "$1$2<redacted>");
    let s = EMAIL.replace_all(&s, "<email>");
    let secret = |run: &str| {
        run.chars().any(|c| c.is_ascii_digit()) && run.chars().any(|c| c.is_ascii_alphabetic())
    };
    OPAQUE
        .replace_all(&s, |c: &Captures| {
            if secret(&c[0]) {
                "<redacted>".to_string()
            } else {
                c[0].to_string()
            }
        })
        .into_owned()
}

/// Whose traces to hide from what the user shares: the home folder and the account name.
#[derive(Debug, Clone, Default)]
pub struct Who {
    pub profile: Option<String>,
    pub user: Option<String>,
}

impl Who {
    /// From `USERPROFILE` or `HOME`, and `USERNAME` or `USER`.
    pub fn from_env() -> Who {
        let var = |names: &[&str]| {
            names
                .iter()
                .find_map(|n| std::env::var(n).ok())
                .filter(|v| !v.trim().is_empty())
        };
        Who {
            profile: var(&["USERPROFILE", "HOME"]),
            user: var(&["USERNAME", "USER"]),
        }
    }
}

/// The user's folder as `%USERPROFILE%` (the exact profile path of `who` first, so a name with spaces goes whole, then
/// any `C:\Users\name`), the account name as `<user>` where it stands alone in a path.
pub fn redact_paths(text: &str, who: &Who) -> String {
    let mut s = text.to_string();
    if let Some(profile) = who
        .profile
        .as_deref()
        .map(|p| p.trim().trim_end_matches(['\\', '/']))
        .filter(|p| p.len() >= 4)
    {
        // Any slash, any case: one folder written several ways.
        let pattern: String = profile
            .chars()
            .map(|c| {
                if matches!(c, '\\' | '/') {
                    r"[\\/]+".to_string()
                } else {
                    regex::escape(&c.to_string())
                }
            })
            .collect();
        s = re(&format!("(?i){pattern}"))
            .replace_all(&s, "%USERPROFILE%")
            .into_owned();
    }
    s = USER_DIR.replace_all(&s, "%USERPROFILE%").into_owned();
    if let Some(user) = who.user.as_deref().map(str::trim).filter(|u| u.len() >= 3) {
        s = re(&format!(
            r##"(?i)([\\/]){}([\\/\s"'<>)]|$)"##,
            regex::escape(user)
        ))
        .replace_all(&s, "$1<user>$2")
        .into_owned();
    }
    s
}

/// Secrets and the user's traces out.
pub fn redact(text: &str, who: &Who) -> String {
    redact_paths(&redact_secrets(text), who)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_url_in_a_sentence_keeps_the_marks_around_it() {
        // The ")" of "(url)" and the stop after it are the sentence's, not the URL's.
        let cases = [
            (
                "error for url (https://host.test/a(1)/b?code=SECRETCODE): dns error",
                "error for url (https://host.test/a(1)/b?<redacted>): dns error",
            ),
            (
                "see https://host.test/s?q=a(b)c&x=1.",
                "see https://host.test/s?<redacted>.",
            ),
            (
                "<https://host.test/p#SECRETFRAG>, then",
                "<https://host.test/p?<redacted>>, then",
            ),
            (
                "{url: https://host.test/p?k=SECRETKEY}",
                "{url: https://host.test/p?<redacted>}",
            ),
            (
                "Cookie: SID=SECRETSID; a=1\nnext line",
                "Cookie: <redacted>\nnext line",
            ),
            (
                r#"{"cookie":"a=SECRETA","n":1}"#,
                r#"{"cookie":"<redacted>","n":1}"#,
            ),
        ];
        for (text, want) in cases {
            assert_eq!(redact_secrets(text), want, "{text}");
        }
    }

    fn who() -> Who {
        Who {
            profile: Some(r"C:\Users\Jane Doe".into()),
            user: Some("Jane".into()),
        }
    }

    #[test]
    fn the_users_folder_and_name_go_from_paths() {
        let w = who();
        assert_eq!(
            redact_paths(r"can't open C:\Users\Jane Doe\Documents\a.txt", &w),
            r"can't open %USERPROFILE%\Documents\a.txt"
        );
        assert_eq!(
            redact_paths("C:/users/jane doe/Documents", &w),
            "%USERPROFILE%/Documents"
        );
        assert_eq!(
            redact_paths(r"\\?\C:\Users\Someone\x", &Who::default()),
            r"%USERPROFILE%\x"
        );
        assert_eq!(
            redact_paths(r"D:\Users\bob\x and E:\users\amy", &Who::default()),
            r"%USERPROFILE%\x and %USERPROFILE%"
        );
        assert_eq!(
            redact_paths(
                r"\\PC\Jane\share and D:\Data",
                &Who {
                    profile: None,
                    user: Some("Jane".into())
                }
            ),
            r"\\PC\<user>\share and D:\Data"
        );
        assert_eq!(
            redact_paths(
                "/home/Jane/notes",
                &Who {
                    profile: Some("/home/Jane".into()),
                    user: Some("Jane".into())
                }
            ),
            "%USERPROFILE%/notes"
        );
        assert_eq!(
            redact_paths("Janet and Jane's", &w),
            "Janet and Jane's",
            "a name in prose isn't a path"
        );
    }
}

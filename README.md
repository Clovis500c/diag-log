# diag-log

A local diagnostics log for desktop apps, so a bug report carries facts. Nothing is ever sent anywhere.

- One line per event in `diagnostics.log`, in a folder you choose, rotated by size: 5 files of 1 MB at most.
- Tokens, keys, cookies, URL queries and emails are redacted before the disk, whatever the caller passes.
- A line's detail (what an error said) and the user's folder and name are left out of a shared line unless the user agrees.
- A dedicated thread writes, so a slow disk never holds up the caller. A failing log never takes the app down.
- Panics land in the file, and a marker finds a run that ended without closing (a native crash, a kill).

```rust
diag_log::init(&data_dir);
let crashed = diag_log::mark_running(&data_dir, env!("CARGO_PKG_VERSION"));
diag_log::warn("update", "check failed", &error.to_string());
let problems = diag_log::recent(&data_dir, |e| e.level >= diag_log::Level::Warn, 20);
let shared: Vec<String> = problems.iter().map(|e| e.show(false, &diag_log::Who::from_env())).collect();
diag_log::mark_closed(&data_dir); // at a clean exit
```

What it does not do: send logs, plug into the `log` or `tracing` facades, rotate by date, or catch every secret
(redaction is pattern-based: keep secrets out of messages in the first place).

License: MIT.

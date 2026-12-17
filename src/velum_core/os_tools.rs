//! Safe OS-tool probing and bounded-deadline subprocess execution with a cleared
//! environment and process-tree termination.

use std::env;
use std::error::Error;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::json::JsonValue;

/// Execution/probe outcome recorded in a tool ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolLedgerState {
    Pass,
    Fail,
    NotInstalled,
    UnsupportedEnv,
    NotRun,
}

impl ToolLedgerState {
    pub fn as_str(&self) -> &'static str {
        match self {
            ToolLedgerState::Pass => "pass",
            ToolLedgerState::Fail => "fail",
            ToolLedgerState::NotInstalled => "not_installed",
            ToolLedgerState::UnsupportedEnv => "unsupported_env",
            ToolLedgerState::NotRun => "not_run",
        }
    }
}

/// Structured ledger record for an external tool check or invocation.
#[derive(Debug, Clone)]
pub struct ToolLedgerEntry {
    pub tool: String,
    pub state: ToolLedgerState,
    pub detail: String,
}

impl ToolLedgerEntry {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("tool", JsonValue::Str(self.tool.clone())),
            ("state", JsonValue::Str(self.state.as_str().to_string())),
            ("detail", JsonValue::Str(self.detail.clone())),
        ])
    }
}

/// Captured bounded output of a subprocess execution.
#[derive(Debug, Clone)]
pub struct ToolOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

/// Error returned when an OS tool cannot be invoked or violates policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsToolError {
    pub state: ToolLedgerState,
    pub message: String,
}

impl OsToolError {
    pub fn new(state: ToolLedgerState, message: impl Into<String>) -> Self {
        Self {
            state,
            message: message.into(),
        }
    }
}

impl fmt::Display for OsToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.state.as_str(), self.message)
    }
}

impl Error for OsToolError {}

/// Checks whether `name` exists as an executable binary on `PATH` without spawning a process.
pub fn probe_binary(name: &str) -> ToolLedgerState {
    if name.is_empty() || name.contains('\0') {
        return ToolLedgerState::NotInstalled;
    }

    let candidate = Path::new(name);
    if candidate.components().count() > 1 {
        return if is_executable_file(candidate) {
            ToolLedgerState::Pass
        } else {
            ToolLedgerState::NotInstalled
        };
    }

    let path_var = match env::var_os("PATH") {
        Some(v) => v,
        None => return ToolLedgerState::NotInstalled,
    };

    for dir in env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let full = dir.join(name);
        if is_executable_file(&full) {
            return ToolLedgerState::Pass;
        }
        #[cfg(windows)]
        {
            for ext in [".exe", ".cmd", ".bat", ".com"] {
                let with_ext = dir.join(format!("{name}{ext}"));
                if is_executable_file(&with_ext) {
                    return ToolLedgerState::Pass;
                }
            }
        }
    }

    ToolLedgerState::NotInstalled
}

fn is_executable_file(path: &Path) -> bool {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return false,
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

struct PipeCapture {
    buf: Arc<Mutex<Vec<u8>>>,
    done_rx: mpsc::Receiver<()>,
    handle: thread::JoinHandle<()>,
}

impl PipeCapture {
    fn spawn<R: Read + Send + 'static>(mut reader: R, max_output: usize) -> Self {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::clone(&buf);
        let (tx, done_rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let mut chunk = [0u8; 8192];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Ok(mut guard) = shared.lock() {
                            if guard.len() < max_output {
                                let take = (max_output - guard.len()).min(n);
                                guard.extend_from_slice(&chunk[..take]);
                            }
                        }
                        // Continue draining so the child never blocks on a full pipe.
                    }
                    Err(_) => break,
                }
            }
            let _ = tx.send(());
        });
        Self {
            buf,
            done_rx,
            handle,
        }
    }

    fn finish_normal(self) -> Vec<u8> {
        let _ = self.handle.join();
        self.buf.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn finish_timed_out(self, grace_until: Instant) -> Vec<u8> {
        // Wait briefly for EOF after killing the process tree, then detach without
        // blocking past the deadline if an escaped descendant still holds the pipe.
        let wait = grace_until.saturating_duration_since(Instant::now());
        if !wait.is_zero() && self.done_rx.recv_timeout(wait).is_ok() {
            let _ = self.handle.join();
        }
        self.buf.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

fn run_kill_helper_bounded(mut cmd: Command, max_wait: Duration) {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Ok(mut helper) = cmd.spawn() {
        let stop_at = Instant::now() + max_wait;
        loop {
            match helper.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if Instant::now() >= stop_at {
                        let _ = helper.kill();
                        let _ = helper.wait();
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => {
                    let _ = helper.kill();
                    let _ = helper.wait();
                    break;
                }
            }
        }
    }
}

fn kill_process_tree(child: &mut Child) {
    let pid = child.id();
    #[cfg(windows)]
    {
        let taskkill = env::var_os("SystemRoot")
            .map(|r| PathBuf::from(r).join("System32").join("taskkill.exe"))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("taskkill"));
        let mut cmd = Command::new(taskkill);
        cmd.args(["/F", "/T", "/PID", &pid.to_string()]);
        run_kill_helper_bounded(cmd, Duration::from_millis(300));
    }
    #[cfg(unix)]
    {
        let pgid_arg = format!("-{pid}");
        let mut cmd = Command::new("kill");
        cmd.args(["-KILL", &pgid_arg]);
        run_kill_helper_bounded(cmd, Duration::from_millis(300));
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Runs `bin` with a cleared environment (`env_clear()` + minimal `PATH` + explicit
/// `env_allowlist`), capped stdout/stderr readers, and a hard wall-clock deadline.
///
/// When `timeout` expires, the entire child process tree is terminated (process group
/// kill on Unix, `taskkill /F /T` on Windows) and the call returns without blocking on
/// pipe reader threads past the deadline.
pub fn run_with_deadline(
    bin: &str,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    timeout: Duration,
    max_output: usize,
    env_allowlist: &[(&str, &str)],
) -> Result<ToolOutput, OsToolError> {
    if bin.is_empty() || bin.contains('\0') {
        return Err(OsToolError::new(
            ToolLedgerState::Fail,
            "invalid binary name",
        ));
    }

    let mut cmd = Command::new(bin);
    cmd.args(args);
    cmd.env_clear();

    let has_custom_path = env_allowlist
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("PATH"));
    if !has_custom_path {
        if let Some(p) = env::var_os("PATH") {
            cmd.env("PATH", p);
        } else {
            #[cfg(unix)]
            cmd.env("PATH", "/usr/bin:/bin");
        }
    }
    #[cfg(windows)]
    {
        if let Some(root) = env::var_os("SystemRoot") {
            cmd.env("SystemRoot", root);
        }
    }
    for (k, v) in env_allowlist {
        cmd.env(k, v);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Put the child in its own process group so timeout kills every descendant.
        cmd.process_group(0);
    }

    cmd.stdin(if stdin_data.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        let state = if e.kind() == std::io::ErrorKind::NotFound {
            ToolLedgerState::NotInstalled
        } else {
            ToolLedgerState::Fail
        };
        OsToolError::new(state, format!("failed to spawn '{bin}': {e}"))
    })?;

    let stdin_handle = if let Some(data) = stdin_data {
        let owned = data.to_vec();
        child.stdin.take().map(|mut pipe| {
            thread::spawn(move || {
                let _ = pipe.write_all(&owned);
                let _ = pipe.flush();
            })
        })
    } else {
        None
    };

    let stdout_cap = child
        .stdout
        .take()
        .map(|pipe| PipeCapture::spawn(pipe, max_output));
    let stderr_cap = child
        .stderr
        .take()
        .map(|pipe| PipeCapture::spawn(pipe, max_output));

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    kill_process_tree(&mut child);
                    break None;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                kill_process_tree(&mut child);
                break None;
            }
        }
    };

    let (stdout, stderr) = if timed_out {
        // Detach stdin writer on timeout so a stalled pipe never blocks return.
        drop(stdin_handle);
        let grace_until = Instant::now() + Duration::from_millis(50);
        let out = stdout_cap
            .map(|c| c.finish_timed_out(grace_until))
            .unwrap_or_default();
        let err = stderr_cap
            .map(|c| c.finish_timed_out(grace_until))
            .unwrap_or_default();
        (out, err)
    } else {
        if let Some(h) = stdin_handle {
            let _ = h.join();
        }
        let out = stdout_cap
            .map(PipeCapture::finish_normal)
            .unwrap_or_default();
        let err = stderr_cap
            .map(PipeCapture::finish_normal)
            .unwrap_or_default();
        (out, err)
    };

    let exit_code = match exit_status {
        Some(s) => s.code().unwrap_or(-1),
        None => -1,
    };

    Ok(ToolOutput {
        exit_code,
        stdout,
        stderr,
        timed_out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_entry_serializes() {
        let entry = ToolLedgerEntry {
            tool: "git".to_string(),
            state: ToolLedgerState::NotInstalled,
            detail: "missing from PATH".to_string(),
        };
        let j = entry.to_json();
        assert_eq!(j.get("tool").and_then(JsonValue::as_str), Some("git"));
        assert_eq!(
            j.get("state").and_then(JsonValue::as_str),
            Some("not_installed")
        );
    }

    #[test]
    fn deadline_kills_child_tree_and_returns_promptly() {
        let start = Instant::now();
        #[cfg(windows)]
        let res = run_with_deadline(
            "cmd",
            &[
                "/C",
                "powershell -NoProfile -NonInteractive -Command \"Start-Sleep -Seconds 5\"",
            ],
            None,
            Duration::from_millis(250),
            4096,
            &[],
        )
        .expect("spawn cmd");
        #[cfg(unix)]
        let res = run_with_deadline(
            "sh",
            &["-c", "sleep 5 & sleep 5"],
            None,
            Duration::from_millis(200),
            4096,
            &[],
        )
        .expect("spawn sh");

        let elapsed = start.elapsed();
        assert!(res.timed_out, "expected timeout");
        assert_eq!(res.exit_code, -1);
        assert!(
            elapsed < Duration::from_secs(2),
            "deadline must kill process tree and return promptly, took {elapsed:?}"
        );
    }
}

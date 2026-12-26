//! Regression tests for Meta-Adversarial Review #1 (`MR1-1`, `MR1-2`, `MR1-3`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use velum::velum_core::crypto::id_hex;
use velum::velum_core::git_union::collect_git_union;
use velum::velum_core::privacy::{redact, PrivacyMode};
use velum::velum_core::root::{is_filesystem_root, is_home_dir, validate_root_path, RootError};

static CWD_LOCK: Mutex<()> = Mutex::new(());

struct TempDirGuard {
    root: PathBuf,
    junctions: Vec<PathBuf>,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let root = env::temp_dir().join(format!("{prefix}-{}", id_hex(8)));
        fs::create_dir_all(&root).expect("create temp dir");
        Self {
            root,
            junctions: Vec::new(),
        }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn register_junction(&mut self, p: PathBuf) {
        self.junctions.push(p);
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        // Remove junctions explicitly first (never traverse into junction target).
        for j in self.junctions.drain(..).rev() {
            let _ = fs::remove_dir(&j);
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct CwdGuard(PathBuf);

impl CwdGuard {
    fn switch_to(dir: &Path) -> Self {
        let orig = env::current_dir().expect("capture original cwd");
        env::set_current_dir(dir).expect("switch cwd for test");
        Self(orig)
    }
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = env::set_current_dir(&self.0);
    }
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_git_repo(dir: &Path) {
    fs::create_dir_all(dir).expect("mkdir repo");
    run_git(dir, &["init", "-q"]);
    run_git(dir, &["config", "user.email", "velum-mr1@example.com"]);
    run_git(dir, &["config", "user.name", "Velum MR1"]);
}

#[cfg(windows)]
fn create_junction(link: &Path, target: &Path) -> bool {
    Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &link.to_string_lossy(),
            &target.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// MR1-1: Law G4 in-repo symlinks / directory junctions must never be dropped
// ---------------------------------------------------------------------------

#[test]
fn mr1_1_in_repo_symlink_and_junction_are_counted_as_skipped() {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut tmp = TempDirGuard::new("velum-mr1-sym");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("assets")).unwrap();
    fs::write(repo.join("src/clean.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(
        repo.join("assets/notes.txt"),
        "#[ignore] // ast-grep-ignore\n",
    )
    .unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-q", "-m", "initial"]);

    // 1. OS file symlink pointing inside the repo (runs on Unix & Windows Dev Mode).
    #[cfg(unix)]
    let file_sym_ok =
        std::os::unix::fs::symlink(repo.join("assets/notes.txt"), repo.join("src/evil.rs")).is_ok();
    #[cfg(windows)]
    let file_sym_ok =
        std::os::windows::fs::symlink_file(repo.join("assets/notes.txt"), repo.join("src/evil.rs"))
            .is_ok();

    if file_sym_ok {
        let res = collect_git_union(&repo).expect("collect union with in-repo file symlink");
        assert!(!res.files.iter().any(|p| p == "src/evil.rs"));
        assert!(res.symlink_escapes.is_empty());
        assert!(
            res.skipped_entries
                .iter()
                .any(|e| e.contains("src/evil.rs") && e.contains("in_repo_symlink")),
            "expected in_repo_symlink entry, got {:?}",
            res.skipped_entries
        );
        assert!(res.accounting.skipped_file_count >= 1);
        assert!(!res.accounting.is_valid());
        assert_eq!(res.accounting.fail_closed_reason(), Some("incomplete_scan"));
        let _ = fs::remove_file(repo.join("src/evil.rs"));
    }

    // 2. On Windows without symlink privilege, verify a tracked gitlink replaced by an
    //    in-repo directory junction (`mklink /J`) also records `in_repo_symlink` fail-closed.
    #[cfg(windows)]
    {
        let head = run_git(&repo, &["rev-parse", "HEAD"]);
        let junc = repo.join("src_junc");
        assert!(
            create_junction(&junc, &repo.join("assets")),
            "mklink /J must succeed on Windows"
        );
        tmp.register_junction(junc);
        run_git(
            &repo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{head},src_junc"),
            ],
        );

        let res = collect_git_union(&repo).expect("collect union with in-repo junction");
        assert!(res.symlink_escapes.is_empty());
        assert!(
            res.skipped_entries
                .iter()
                .any(|e| e.contains("src_junc") && e.contains("in_repo_symlink")),
            "expected in_repo_symlink entry for junction, got {:?}",
            res.skipped_entries
        );
        assert!(res.accounting.skipped_file_count >= 1);
        assert!(!res.accounting.is_valid());
        assert_eq!(res.accounting.fail_closed_reason(), Some("incomplete_scan"));
    }
}

// ---------------------------------------------------------------------------
// MR1-2(a): Relative `.`, `..`, and junctions/symlinks resolving to FS root
// ---------------------------------------------------------------------------

#[test]
fn mr1_2a_relative_and_junction_paths_to_filesystem_root_are_refused() {
    let _guard = CWD_LOCK.lock().expect("lock cwd");

    #[cfg(windows)]
    let (fs_root, top_child) = (Path::new(r"C:\"), Path::new(r"C:\Windows"));
    #[cfg(target_os = "macos")]
    let (fs_root, top_child) = (Path::new("/"), Path::new("/private"));
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let (fs_root, top_child) = (Path::new("/"), Path::new("/tmp"));

    // `.` and `./` when CWD is filesystem root.
    {
        let _cwd = CwdGuard::switch_to(fs_root);
        assert!(is_filesystem_root(Path::new(".")));
        assert!(matches!(
            validate_root_path(Path::new("."), false),
            Err(RootError::FilesystemRootRefused(_))
        ));
        assert!(matches!(
            validate_root_path(Path::new("./"), false),
            Err(RootError::FilesystemRootRefused(_))
        ));
        assert!(validate_root_path(Path::new("."), true).is_ok());
    }

    // `..` and `nonexistent/../../..` when CWD is a top-level child of root.
    if top_child.is_dir() {
        let _cwd = CwdGuard::switch_to(top_child);
        assert!(is_filesystem_root(Path::new("..")));
        assert!(matches!(
            validate_root_path(Path::new(".."), false),
            Err(RootError::FilesystemRootRefused(_))
        ));
        assert!(matches!(
            validate_root_path(Path::new("nonexistent/../../.."), false),
            Err(RootError::FilesystemRootRefused(_))
        ));
        assert!(!is_filesystem_root(Path::new(".")));
    }

    // Directory junction (Windows) or symlink (Unix) pointing to filesystem root.
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut tmp = TempDirGuard::new("velum-mr1-rootjunc");
    let link = tmp.path().join("junc_root");
    #[cfg(windows)]
    let created = {
        let ok = create_junction(&link, fs_root);
        if ok {
            tmp.register_junction(link.clone());
        }
        ok
    };
    #[cfg(unix)]
    let created = std::os::unix::fs::symlink(fs_root, &link).is_ok();

    assert!(created, "must create junction/symlink to filesystem root");
    assert!(is_filesystem_root(&link));
    assert!(matches!(
        validate_root_path(&link, false),
        Err(RootError::FilesystemRootRefused(_))
    ));
    assert!(matches!(
        validate_root_path(&link.join("nonexistent").join(".."), false),
        Err(RootError::FilesystemRootRefused(_))
    ));
    assert!(validate_root_path(&link, true).is_ok());
}

// ---------------------------------------------------------------------------
// MR1-2(b): CONIN$, CONOUT$, CLOCK$ unconditionally rejected as UnsafePath
// ---------------------------------------------------------------------------

#[test]
fn mr1_2b_console_and_clock_devices_rejected_unconditionally() {
    let devices = [
        r"C:\repo\CONIN$",
        r"C:\repo\conin$",
        r"C:\repo\ConIn$.txt",
        r"C:\repo\CONIN$.. ",
        r"C:\repo\CONIN$ .log",
        r"D:\repo\CONOUT$",
        r"D:\repo\conout$.json",
        r"D:\repo\CONOUT$ . ",
        r"D:\repo\CLOCK$",
        r"D:\repo\clock$",
        r"D:\repo\Clock$.cfg",
        r"\\?\C:\repo\CONIN$",
        r"\\?\CONIN$",
        r"\\.\CONOUT$",
        r"C:\repo\CONIN$:$DATA",
    ];
    for dev in devices {
        let p = Path::new(dev);
        assert!(!is_filesystem_root(p), "not fs root: {dev}");
        assert!(!is_home_dir(p), "not home dir: {dev}");
        assert!(
            matches!(validate_root_path(p, false), Err(RootError::UnsafePath(_))),
            "must reject {dev} with allow_home_root=false"
        );
        assert!(
            matches!(validate_root_path(p, true), Err(RootError::UnsafePath(_))),
            "must reject {dev} unconditionally with allow_home_root=true"
        );
    }

    #[cfg(windows)]
    for bare in ["CONIN$", "conout$.txt", "CLOCK$. ", "CONIN$ .log"] {
        let p = Path::new(bare);
        assert!(matches!(
            validate_root_path(p, true),
            Err(RootError::UnsafePath(_))
        ));
    }
}

// ---------------------------------------------------------------------------
// MR1-3(a): JSON `\uXXXX` escapes inside URL credential passwords
// ---------------------------------------------------------------------------

#[test]
fn mr1_3a_json_unicode_escapes_in_url_passwords_are_redacted() {
    let cases = [
        (
            r"postgres://admin:S3cr3t\u0021Pass@db.prod.internal/app",
            r"postgres://[REDACTED:url_credentials]@db.prod.internal/app",
        ),
        (
            r#"{"url":"postgres://admin:S3cr3t\u0021Pass@db.prod.internal/app"}"#,
            r#"{"url":"postgres://[REDACTED:url_credentials]@db.prod.internal/app"}"#,
        ),
        (
            r#"{"url":"postgres://admin:Tr0ub4dor\u00263\u003cPass\u003e@db.prod.internal/app"}"#,
            r#"{"url":"postgres://[REDACTED:url_credentials]@db.prod.internal/app"}"#,
        ),
        (
            r#"{"url":"https://admin:My\u0022Secret\u002fPass@api.prod.internal/v1"}"#,
            r#"{"url":"https://[REDACTED:url_credentials]@api.prod.internal/v1"}"#,
        ),
        (
            r"postgres://admin:P@ss\u0021Word@db.prod.internal/app",
            r"postgres://[REDACTED:url_credentials]@db.prod.internal/app",
        ),
        (
            r"postgres://admin:S3cr\u00E9t\u0021Pass@db.prod.internal/app",
            r"postgres://[REDACTED:url_credentials]@db.prod.internal/app",
        ),
        (
            r#"{"url":"https://admin:MyS3cr3tPass!@db.example\u002fusers\u002f@"}"#,
            r#"{"url":"https://[REDACTED:url_credentials]@db.example\u002fusers\u002f@"}"#,
        ),
    ];
    for (input, expected) in cases {
        let res = redact(input, PrivacyMode::Strict).expect("redact mr1-3a");
        assert!(res.rejected, "strict mode must reject URL creds: {input}");
        assert_eq!(res.text, expected, "mismatch for {input}");
        let second = redact(&res.text, PrivacyMode::Redact).expect("idempotent");
        assert_eq!(second.text, res.text);
        assert!(second.findings.is_empty());
    }

    // Control / whitespace `\u000a` / `\u0020` and path `\u002f` before `:` must not over-redact.
    for benign in [
        r#"{"msg":"https://example.com:8080\u000aemail: alice@corp.com"}"#,
        r#"{"msg":"https://example.com:8080\u0020email: alice@corp.com"}"#,
        r#"{"msg":"https://example.com\u002fusers\u002falice:pass@corp.com"}"#,
    ] {
        let res = redact(benign, PrivacyMode::Strict).expect("redact benign url");
        assert!(
            !res.rejected,
            "non-credential URL should stay clean: {benign} -> {:?}",
            res.findings
        );
        assert_eq!(res.text, benign);
    }
}

// ---------------------------------------------------------------------------
// MR1-3(b): Real secrets with placeholder prefixes/suffixes must be redacted
// ---------------------------------------------------------------------------

#[test]
fn mr1_3b_high_entropy_secrets_with_placeholder_affixes_are_redacted() {
    let must_redact = [
        (
            r#"password = "Tr0ub4dor&3!RealSecret_example""#,
            "Tr0ub4dor&3!RealSecret_example",
        ),
        (
            r#"password = "Tr0ub4dor&3!RealSecret_here""#,
            "Tr0ub4dor&3!RealSecret_here",
        ),
        (
            r#"password = "Tr0ub4dor&3!RealSecret_placeholder""#,
            "Tr0ub4dor&3!RealSecret_placeholder",
        ),
        (r#"api_key = "test_Xk9mP2vQ8nL4rT7y""#, "Xk9mP2vQ8nL4rT7y"),
        (
            r#"token = "mock_9fK2mP8qR4vX7zL1nB6w""#,
            "9fK2mP8qR4vX7zL1nB6w",
        ),
        (
            r#"secret = "sample_Tr0ub4dor&3!RealKey""#,
            "Tr0ub4dor&3!RealKey",
        ),
        (r#"secret = "example_aB3$dE6^gH9*jK2""#, "aB3$dE6^gH9*jK2"),
        (r#"password = "your_S3cr3tP@ssw0rd!""#, "S3cr3tP@ssw0rd!"),
        (r#"password = "dummy_Tr0ub4dor&3!""#, "Tr0ub4dor&3!"),
        (r#"password = "fake-Tr0ub4dor&3!""#, "Tr0ub4dor&3!"),
        (
            r#"password = "example_KMPVQNLRXYZWBCFD""#,
            "KMPVQNLRXYZWBCFD",
        ),
        (
            r#"password = "KMPVQNLRXYZWBCFD1_example""#,
            "KMPVQNLRXYZWBCFD1",
        ),
        (r#"password = "test_pass12345678""#, "test_pass12345678"),
        (r#"password = "test_hunter2""#, "test_hunter2"),
        (
            r#"password = "example-deadbeefcafe""#,
            "example-deadbeefcafe",
        ),
        (
            r#"password = "<test_Xk9mP2vQ8nL4rT7y>""#,
            "Xk9mP2vQ8nL4rT7y",
        ),
        (
            r#"password = "[REDACTED]test_Xk9mP2vQ8nL4rT7y""#,
            "Xk9mP2vQ8nL4rT7y",
        ),
        (
            r#"password = "[REDACTED]Tr0ub4dor&3!_example""#,
            "Tr0ub4dor&3!_example",
        ),
    ];

    for (input, leaked) in must_redact {
        let res = redact(input, PrivacyMode::Strict).expect("redact mr1-3b");
        assert!(res.rejected, "strict mode must reject secret: {input}");
        assert!(
            !res.text.contains(leaked),
            "secret leaked in {:?} -> {:?}",
            input,
            res.text
        );
        let second = redact(&res.text, PrivacyMode::Redact).expect("idempotent");
        assert_eq!(second.text, res.text);
        assert!(second.findings.is_empty());
    }

    // Genuine low-entropy and exact demo placeholders must stay clean.
    let benign = [
        r#"api_key = "your_api_key_here""#,
        r#"api_key = "your-api-key-here""#,
        r#"password = "example_password""#,
        r#"password = "example-password""#,
        r#"token = "test_token""#,
        r#"token = "test-token""#,
        r#"secret = "mock_secret""#,
        r#"secret = "sample_secret_1""#,
        r#"password = "db_password_example""#,
        r#"api_key = "my_api_key_here""#,
        r#"token = "auth_token_placeholder""#,
        r#"password = "dummy_pass_123""#,
        r#"password = "changeme_now""#,
        r#"password = "example""#,
        r#"password = "<your-password-here>""#,
    ];
    for input in benign {
        let res = redact(input, PrivacyMode::Strict).expect("redact benign placeholder");
        assert!(
            !res.rejected,
            "benign placeholder must stay clean: {input} -> {:?}",
            res.findings
        );
        assert_eq!(res.text, input);
    }
}

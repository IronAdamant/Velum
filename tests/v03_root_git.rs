//! Integration tests for Velum v0.3.x shared filesystem and Git primitives:
//! `velum_core::root` and `velum_core::git_union`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use velum::velum_core::crypto::id_hex;
use velum::velum_core::git_union::{
    collect_git_union, compute_union_paths, is_c_cpp_header, is_tests_or_gates_path,
    normalize_rel_path, DenominatorAccounting, GitUnionError, C_CPP_HEADER_EXTENSIONS,
    DENOMINATOR_SOURCE,
};
use velum::velum_core::json::JsonValue;
use velum::velum_core::root::{
    discover_git_root, has_git_marker, has_ntfs_ads, is_filesystem_root, is_home_dir,
    is_home_dir_with_env, read_gitdir_file, sanitize_ntfs_path, select_workspace_root,
    strip_verbatim_prefix, validate_root_path, RootError,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = env::temp_dir().join(format!("{prefix}-{}", id_hex(8)));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_git(dir: &Path, args: &[&str]) {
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
        .expect("spawn git for test");
    assert!(
        out.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(dir: &Path) {
    fs::create_dir_all(dir).expect("mkdir repo");
    run_git(dir, &["init", "-q"]);
    run_git(dir, &["config", "user.email", "velum-test@example.com"]);
    run_git(dir, &["config", "user.name", "Velum Test"]);
}

// ---------------------------------------------------------------------------
// 1. root.rs: Windows/POSIX $HOME refusal, verbatim/NTFS, worktrees, selector
// ---------------------------------------------------------------------------

#[test]
fn root_refuses_windows_posix_home_and_filesystem_roots_with_override() {
    let homes = [
        r"C:\Users\miko5",
        r"c:\users\Alice\",
        r"\\?\C:\Users\miko5",
        r"\\?\C:\Users\miko5. :$DATA",
        r"C:\Users\miko5\sub\..",
        "/Users/alice",
        "/Users/alice/",
        "/home/bob",
        "/home/bob/.",
        "/root",
    ];
    for home in homes {
        let p = Path::new(home);
        assert!(is_home_dir_with_env(p, &[]), "must detect home: {home}");
        assert!(matches!(
            validate_root_path(p, false),
            Err(RootError::HomeDirRefused(_))
        ));
    }

    let roots = [
        "/",
        "///",
        "/tmp/..",
        r"C:\",
        r"C:/",
        r"\\?\C:\",
        r"\\?\D:",
        r"C:\sub\..",
        r"\\filesrv\share",
        r"\\?\UNC\filesrv\share",
    ];
    for fs_root in roots {
        let p = Path::new(fs_root);
        assert!(is_filesystem_root(p), "must detect fs root: {fs_root}");
        assert!(matches!(
            validate_root_path(p, false),
            Err(RootError::FilesystemRootRefused(_))
        ));
    }

    // Subdirectories inside home are NOT home directories themselves.
    for valid_sub in [
        r"C:\Users\miko5\projects\velum",
        "/Users/alice/code/app",
        "/home/bob/work/repo",
    ] {
        assert!(!is_home_dir_with_env(Path::new(valid_sub), &[]));
        assert!(validate_root_path(Path::new(valid_sub), false).is_ok());
    }

    // Live process USERPROFILE / HOME must be refused when allow_home_root=false
    // and allowed when allow_home_root=true.
    if let Some(env_home) = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME")) {
        let hp = PathBuf::from(env_home);
        assert!(is_home_dir(&hp));
        assert!(matches!(
            validate_root_path(&hp, false),
            Err(RootError::HomeDirRefused(_))
        ));
        assert!(validate_root_path(&hp, true).is_ok());
    }

    // Explicit allow_home_root: true bypasses home/root refusal, yet still blocks NTFS ADS.
    assert!(validate_root_path(Path::new(r"C:\Users\miko5"), true).is_ok());
    assert!(validate_root_path(Path::new("/"), true).is_ok());
    assert!(matches!(
        validate_root_path(Path::new(r"D:\repo\dir::$DATA"), true),
        Err(RootError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_root_path(Path::new(""), false),
        Err(RootError::InvalidPath(_))
    ));
    assert!(matches!(
        validate_root_path(Path::new("bad\0path"), false),
        Err(RootError::InvalidPath(_))
    ));

    // VL6: Windows device namespace & reserved DOS device paths MUST be unconditionally
    // rejected as UnsafePath (never misclassified as FilesystemRootRefused or overridable).
    for dev in [
        r"\\?\CON",
        r"//?/CON",
        r"\\.\CON",
        r"\\.\PhysicalDrive0",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1",
        r"\\?\PIPE\velum",
        r"C:\repo\CON",
        r"C:\repo\NUL.txt",
        r"D:\repo\COM1",
    ] {
        let p = Path::new(dev);
        assert!(
            !is_filesystem_root(p),
            "device path must not classify as filesystem root: {dev}"
        );
        assert!(
            matches!(validate_root_path(p, false), Err(RootError::UnsafePath(_))),
            "device path must fail with UnsafePath (allow_home_root=false): {dev}"
        );
        assert!(
            matches!(validate_root_path(p, true), Err(RootError::UnsafePath(_))),
            "device path must fail unconditionally with UnsafePath (allow_home_root=true): {dev}"
        );
    }
}

#[test]
fn root_verbatim_strip_ntfs_sanitize_and_worktree_discovery() {
    assert_eq!(
        strip_verbatim_prefix(Path::new(r"\\?\D:\Coding Projects\Velum")),
        PathBuf::from(r"D:\Coding Projects\Velum")
    );
    assert_eq!(
        strip_verbatim_prefix(Path::new(r"//?/D:/Coding Projects/Velum")),
        PathBuf::from(r"D:/Coding Projects/Velum")
    );
    assert_eq!(
        strip_verbatim_prefix(Path::new(r"\\?\UNC\nas\code\velum")),
        PathBuf::from(r"\\nas\code\velum")
    );
    assert_eq!(
        sanitize_ntfs_path(Path::new(r"D:\repo\sub. . \file.rs:Zone.Identifier:$DATA")),
        PathBuf::from(r"D:\repo\sub\file.rs")
    );
    assert!(has_ntfs_ads(Path::new(r"C:\repo\x:stream")));
    assert!(!has_ntfs_ads(Path::new(r"C:\repo\x")));

    let tmp = TempDirGuard::new("velum-root-wt");
    let main_repo = tmp.path().join("main-repo");
    let sub_dir = main_repo.join("crates").join("core");
    let nested_file = sub_dir.join("lib.rs");
    init_git_repo(&main_repo);
    fs::create_dir_all(&sub_dir).unwrap();
    fs::write(&nested_file, "// lib\n").unwrap();

    // Discovers nearest .git directory from deep directory AND from a file path.
    let canon_main = strip_verbatim_prefix(&fs::canonicalize(&main_repo).unwrap());
    assert_eq!(discover_git_root(&sub_dir, false).unwrap(), canon_main);
    assert_eq!(discover_git_root(&nested_file, false).unwrap(), canon_main);
    assert!(has_git_marker(&canon_main));

    // Discovers linked worktree where `.git` is a gitdir file, and rejects fake `.git` file.
    let wt_dir = tmp.path().join("linked-wt");
    let wt_sub = wt_dir.join("src");
    fs::create_dir_all(&wt_sub).unwrap();
    let fake_gitdir = main_repo.join(".git").join("worktrees").join("linked-wt");
    fs::create_dir_all(&fake_gitdir).unwrap();
    fs::write(
        wt_dir.join(".git"),
        format!("gitdir: {}\n", fake_gitdir.display()),
    )
    .unwrap();
    let canon_wt = strip_verbatim_prefix(&fs::canonicalize(&wt_dir).unwrap());
    assert!(read_gitdir_file(&wt_dir.join(".git")).is_some());
    assert_eq!(discover_git_root(&wt_sub, false).unwrap(), canon_wt);

    let bogus = tmp.path().join("bogus-gitfile");
    fs::create_dir_all(&bogus).unwrap();
    fs::write(bogus.join(".git"), "not a valid gitdir header\n").unwrap();
    assert!(!has_git_marker(&bogus));
    assert!(matches!(
        discover_git_root(&bogus, false),
        Err(RootError::NotGitRepo(_))
    ));
}

#[test]
fn root_select_workspace_root_skips_home_and_picks_deepest_repo() {
    let tmp = TempDirGuard::new("velum-ws-select");
    let outer = tmp.path().join("outer-repo");
    let inner = outer.join("nested").join("inner-repo");
    let sibling = tmp.path().join("sibling-repo");
    init_git_repo(&outer);
    init_git_repo(&inner);
    init_git_repo(&sibling);

    let canon_outer = strip_verbatim_prefix(&fs::canonicalize(&outer).unwrap());
    let canon_inner = strip_verbatim_prefix(&fs::canonicalize(&inner).unwrap());
    let canon_sibling = strip_verbatim_prefix(&fs::canonicalize(&sibling).unwrap());

    // Classic AGY bug: workspace[0] is $HOME, workspace[1] is actual repo.
    let home_candidate = PathBuf::from(r"C:\Users\miko5");
    let picked = select_workspace_root(
        Some(&home_candidate),
        &[home_candidate.clone(), outer.clone()],
        false,
    )
    .unwrap();
    assert_eq!(picked, canon_outer);

    // Deepest valid git repo wins over shallower repo and skips $HOME + fs root.
    let picked_deep = select_workspace_root(
        Some(&outer),
        &[
            PathBuf::from("/"),
            PathBuf::from("/home/dev"),
            outer.clone(),
            inner.clone(),
        ],
        false,
    )
    .unwrap();
    assert_eq!(picked_deep, canon_inner);

    // Equal depth tie prefers `cwd` over later workspace entries.
    let picked_tie = select_workspace_root(Some(&sibling), &[outer.clone()], false).unwrap();
    assert_eq!(picked_tie, canon_sibling);

    // All-$HOME candidates fail closed with HomeDirRefused.
    let only_home = select_workspace_root(
        Some(Path::new("/home/dev")),
        &[PathBuf::from(r"C:\Users\dev")],
        false,
    );
    assert!(matches!(only_home, Err(RootError::HomeDirRefused(_))));
}

// ---------------------------------------------------------------------------
// 2. git_union.rs: Law G4 untracked, headers, tests/gates, spaces, deleted
// ---------------------------------------------------------------------------

#[test]
fn git_union_captures_untracked_headers_tests_gates_spaces_and_excludes_deleted() {
    let tmp = TempDirGuard::new("velum-git-union");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    // Tracked files (one of which will be deleted on disk without git rm).
    for d in ["src", "include", "tests", "gates", "docs with spaces"] {
        fs::create_dir_all(repo.join(d)).unwrap();
    }
    fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(repo.join("src/deleted_later.rs"), "// gone\n").unwrap();
    fs::write(repo.join(".gitignore"), "ignored.log\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-q", "-m", "initial"]);
    fs::remove_file(repo.join("src/deleted_later.rs")).unwrap();

    // Add untracked C/C++ headers, executable tests/gates, file with spaces, and ignored file.
    for ext in C_CPP_HEADER_EXTENSIONS {
        fs::write(repo.join(format!("include/api.{ext}")), "// header\n").unwrap();
    }
    fs::write(repo.join("tests/smoke_test.rs"), "#[test] fn t() {}\n").unwrap();
    fs::write(repo.join("gates/runner_gate.rs"), "pub fn gate() {}\n").unwrap();
    fs::write(repo.join("docs with spaces/design note.md"), "# spaces\n").unwrap();
    fs::write(repo.join("ignored.log"), "secret ignore\n").unwrap();

    let res = collect_git_union(&repo).expect("collect Law G4 union");
    assert_eq!(res.accounting.source, DENOMINATOR_SOURCE);
    assert_eq!(res.accounting.subprocess_exit_code, 0);
    assert_eq!(res.accounting.skipped_file_count, 0);
    assert_eq!(res.accounting.skipped_rule_count, 0);
    assert_eq!(res.accounting.scanned_file_count, res.files.len());
    assert!(res.accounting.is_valid() && res.symlink_escapes.is_empty());

    // All paths use '/' and stay sorted & deduped.
    assert!(res.files.iter().all(|p| !p.contains('\\')));
    let mut sorted = res.files.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(res.files, sorted);

    // Deleted and gitignored files are absent; tracked + untracked headers/tests/gates/spaces present.
    for absent in ["src/deleted_later.rs", "ignored.log"] {
        assert!(!res.files.iter().any(|p| p == absent));
    }
    for present in [
        "src/main.rs",
        "tests/smoke_test.rs",
        "gates/runner_gate.rs",
        "docs with spaces/design note.md",
    ] {
        assert!(res.files.iter().any(|p| p == present), "missing {present}");
    }
    for ext in C_CPP_HEADER_EXTENSIONS {
        let expected = format!("include/api.{ext}");
        assert!(res.files.iter().any(|p| p == &expected) && is_c_cpp_header(&expected));
    }
    assert!(
        is_tests_or_gates_path("tests/smoke_test.rs")
            && is_tests_or_gates_path("gates/runner_gate.rs")
    );
    assert_eq!(normalize_rel_path(r".\src\\foo\bar.rs"), "src/foo/bar.rs");

    let acc_json = res.accounting.to_json();
    let denom = acc_json.get("denominator").unwrap();
    assert_eq!(
        denom.get("scanned_file_count").and_then(JsonValue::as_u64),
        Some(res.files.len() as u64)
    );
    assert_eq!(
        acc_json
            .get("subprocess_exit_code")
            .and_then(JsonValue::as_i64),
        Some(0)
    );

    // Non-git directory fails closed with non-zero exit code; $HOME refused before spawn.
    let non_git = tmp.path().join("plain-dir");
    fs::create_dir_all(&non_git).unwrap();
    let err = collect_git_union(&non_git).unwrap_err();
    assert!(matches!(err, GitUnionError::SubprocessFailed { .. }) && err.exit_code() != 0);
    let home_err = collect_git_union(Path::new(r"C:\Users\miko5")).unwrap_err();
    assert!(matches!(
        home_err,
        GitUnionError::InvalidRoot(RootError::HomeDirRefused(_))
    ));

    // Invalid UTF-8 entry in -z output is surfaced, never silently dropped.
    let (valid_u, bad_u) = compute_union_paths(b"ok.rs\0bad\xff.rs\0", b"");
    assert_eq!((valid_u, bad_u.len()), (vec!["ok.rs".to_string()], 1));
    let mut bad_acc = DenominatorAccounting {
        source: DENOMINATOR_SOURCE,
        scanned_file_count: 1,
        skipped_file_count: 1,
        skipped_rule_count: 0,
        subprocess_exit_code: 0,
        headers_included: true,
        tests_and_gates_included: true,
    };
    assert_eq!(bad_acc.fail_closed_reason(), Some("incomplete_scan"));
    bad_acc.skipped_file_count = 0;
    bad_acc.skipped_rule_count = 1;
    assert_eq!(bad_acc.fail_closed_reason(), Some("incomplete_ruleset"));

    // Symlink / Windows junction pointing outside repo root is never scanned and is flagged.
    let outside = tmp.path().join("outside-secret");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("leak.rs"), "const SECRET: &str = \"x\";\n").unwrap();
    let esc_repo = tmp.path().join("esc-repo");
    init_git_repo(&esc_repo);
    fs::write(esc_repo.join("ok.rs"), "fn ok() {}\n").unwrap();

    #[cfg(unix)]
    let linked =
        std::os::unix::fs::symlink(outside.join("leak.rs"), esc_repo.join("escape.rs")).is_ok();
    #[cfg(windows)]
    let linked =
        std::os::windows::fs::symlink_file(outside.join("leak.rs"), esc_repo.join("escape.rs"))
            .is_ok()
            || Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &esc_repo.join("escape_dir").to_string_lossy(),
                    &outside.to_string_lossy(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);

    if linked {
        let esc_res = collect_git_union(&esc_repo).expect("collect union with escape");
        assert!(esc_res.files.iter().any(|p| p == "ok.rs"));
        assert!(!esc_res
            .files
            .iter()
            .any(|p| p.contains("escape") || p.contains("leak.rs")));
        if !esc_res.symlink_escapes.is_empty() {
            assert!(esc_res.accounting.skipped_file_count >= 1 && !esc_res.accounting.is_valid());
        }
    }
}

#[cfg(unix)]
#[test]
fn root_unix_allows_posix_backslash_and_dos_named_dirs() {
    let tmp = TempDirGuard::new("velum-unix-posix");
    for name in [r"dir\with\backslash", "aux", "con", "nul", "prn"] {
        let repo = tmp.path().join(name);
        init_git_repo(&repo);
        let validated = validate_root_path(&repo, false)
            .unwrap_or_else(|e| panic!("unix posix path `{}` rejected: {e}", repo.display()));
        assert_eq!(validated, repo, "must not mangle unix path `{name}`");
        let canon = strip_verbatim_prefix(&fs::canonicalize(&repo).unwrap());
        assert_eq!(
            discover_git_root(&repo, false)
                .unwrap_or_else(|e| panic!("discover_git_root failed for `{name}`: {e}")),
            canon
        );
    }

    // Relative POSIX path containing `\` is not mangled into Windows separators.
    let rel = Path::new(r"./dir\with\backslash");
    assert_eq!(validate_root_path(rel, false).unwrap(), rel);

    // Symlink inside a backslash-named dir pointing to /etc is still refused.
    let link_parent = tmp.path().join(r"link\dir");
    fs::create_dir_all(&link_parent).unwrap();
    let esc_link = link_parent.join("to_etc");
    if std::os::unix::fs::symlink("/etc", &esc_link).is_ok() {
        assert!(matches!(
            validate_root_path(&esc_link, false),
            Err(RootError::UnsafePath(_))
        ));
    }
}

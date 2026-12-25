//! Regression tests for Combined Suite #2 Velum defects (`C2-E2E-1`, `C2-CB-1`, `C2-RT-12`).

use std::ffi::OsString;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;
use std::{env, fs};

#[cfg(windows)]
use velum::velum_core::os_tools::{probe_binary, ToolLedgerState};
use velum::velum_core::{
    crypto::id_hex,
    git_config::parse_core_autocrlf,
    git_union::{collect_git_union, resolve_trusted_git, windows_system_autocrlf_arg},
    json::JsonValue,
    mcp::{
        extract_oversized_id, handle_jsonrpc_line, serve_io, Access, McpHandler, McpServerInfo,
        ToolAnnotations, ToolResult, ToolSpec, MAX_LINE_BYTES, OVERSIZED_ID_PREFIX_BYTES,
    },
    os_tools::{
        resolve_command, resolve_trusted_git as os_resolve_trusted_git, resolve_trusted_sibling,
        resolve_trusted_ssh_keygen, run_with_deadline,
    },
};

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct TempGuard(PathBuf, Vec<PathBuf>);
impl TempGuard {
    fn new(prefix: &str) -> Self {
        let p = env::temp_dir().join(format!("{prefix}-{}", id_hex(8)));
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p, Vec::new())
    }
}
impl Drop for TempGuard {
    fn drop(&mut self) {
        for j in self.1.drain(..).rev() {
            let _ = fs::remove_dir(j);
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct EnvRestore(Vec<(String, Option<OsString>)>);
impl Drop for EnvRestore {
    fn drop(&mut self) {
        for (k, v) in &self.0 {
            if let Some(val) = v {
                env::set_var(k, val);
            } else {
                env::remove_var(k);
            }
        }
    }
}

struct EchoHandler;
impl McpHandler for EchoHandler {
    fn server_info(&self) -> McpServerInfo {
        McpServerInfo {
            name: "c2-test".into(),
            version: "0.3.5".into(),
            instructions: String::new(),
        }
    }
    fn tools(&self) -> Vec<ToolSpec> {
        vec![ToolSpec {
            name: "echo".into(),
            description: "echo".into(),
            input_schema: JsonValue::object(vec![("type", JsonValue::Str("object".into()))]),
            annotations: ToolAnnotations {
                title: "Echo".into(),
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        }]
    }
    fn call_tool(&self, _name: &str, _args: &JsonValue) -> ToolResult {
        ToolResult::ok("ok")
    }
}

// ---------------------------------------------------------------------------
// 1. C2-E2E-1 [P0]: Pure-Rust Windows core.autocrlf lookup + local/worktree
// ---------------------------------------------------------------------------

#[test]
fn c2_e2e_1_autocrlf_parser_and_git_install_layouts() {
    let cases = [
        ("[core]\n\tautocrlf = true\n", Some("true")),
        ("[CORE]\n\tAUTOCRLF = FALSE ; comment\n", Some("false")),
        ("[core] autocrlf = \"input\" # c\n", Some("input")),
        ("[core]\n\tautocrlf\n", Some("true")),
        (
            "[core]\n\tautocrlf = true\n[core \"sub\"]\n\tautocrlf = false\n",
            Some("true"),
        ),
        (
            "[core]\n\tautocrlf = true\n[core]\n\tautocrlf = false\n",
            Some("false"),
        ),
        ("[core]\n\tautocrlf = evil --exec\n", None),
        ("[core \"sub\"]\n\tautocrlf = true\n", None),
    ];
    for (cfg, exp) in cases {
        assert_eq!(parse_core_autocrlf(cfg), exp, "cfg={cfg:?}");
    }

    let tmp = TempGuard::new("velum-c2-e2e1-layout");
    let git_root = tmp.0.join("Git");
    let etc = git_root.join("etc");
    fs::create_dir_all(&etc).unwrap();
    fs::write(etc.join("gitconfig"), "[core]\n\tautocrlf = true\n").unwrap();

    let repo = tmp.0.join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(repo.join(".git/config"), "[core]\n\tfilemode = false\n").unwrap();

    #[rustfmt::skip]
    let layouts = [
        "cmd/git.exe", "bin/git.exe",
        "mingw64/bin/git.exe", "mingw64/libexec/git-core/git.exe",
    ];
    for rel in layouts {
        let bin = git_root.join(rel);
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, b"stub").unwrap();
        assert_eq!(
            windows_system_autocrlf_arg(&bin, &repo).as_deref(),
            Some("core.autocrlf=true"),
            "layout={rel}"
        );
    }

    // Local .git/config explicit override MUST suppress system autocrlf injection.
    let cmd_git = git_root.join("cmd/git.exe");
    fs::write(repo.join(".git/config"), "[core]\n\tautocrlf = false\n").unwrap();
    assert_eq!(windows_system_autocrlf_arg(&cmd_git, &repo), None);

    // Oversized (>64 KiB) system gitconfig is rejected.
    let big_cfg = format!("[core]\n\tautocrlf = true\n# {}\n", "x".repeat(70 * 1024));
    fs::write(etc.join("gitconfig"), big_cfg).unwrap();
    fs::write(repo.join(".git/config"), "[core]\n\tfilemode = false\n").unwrap();
    assert_eq!(windows_system_autocrlf_arg(&cmd_git, &repo), None);
}

#[test]
fn c2_e2e_1_linked_worktree_commondir_and_reparse_refusal() {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut tmp = TempGuard::new("velum-c2-e2e1-wt");
    let git_root = tmp.0.join("Git");
    fs::create_dir_all(git_root.join("cmd")).unwrap();
    fs::create_dir_all(git_root.join("etc")).unwrap();
    let git_bin = git_root.join("cmd/git.exe");
    fs::write(&git_bin, b"stub").unwrap();
    fs::write(
        git_root.join("etc/gitconfig"),
        "[core]\n\tautocrlf = input\n",
    )
    .unwrap();

    // Synthetic linked worktree: wt/.git -> main/.git/worktrees/wt-a -> commondir=../..
    let main_git = tmp.0.join("main/.git");
    let wt_admin = main_git.join("worktrees/wt-a");
    let wt_dir = tmp.0.join("wt-a");
    fs::create_dir_all(&wt_admin).unwrap();
    fs::create_dir_all(&wt_dir).unwrap();
    fs::write(main_git.join("config"), "[core]\n\tfilemode = false\n").unwrap();
    fs::write(wt_admin.join("commondir"), "../..\n").unwrap();
    fs::write(
        wt_dir.join(".git"),
        format!("gitdir: {}\n", wt_admin.display()),
    )
    .unwrap();

    assert_eq!(
        windows_system_autocrlf_arg(&git_bin, &wt_dir).as_deref(),
        Some("core.autocrlf=input")
    );

    // Explicit local autocrlf in main shared .git/config suppresses system autocrlf.
    fs::write(main_git.join("config"), "[core]\n\tautocrlf = false\n").unwrap();
    assert_eq!(windows_system_autocrlf_arg(&git_bin, &wt_dir), None);

    // Explicit worktree-level config.worktree override also suppresses system autocrlf.
    fs::write(main_git.join("config"), "[core]\n\tfilemode = false\n").unwrap();
    fs::write(
        wt_admin.join("config.worktree"),
        "[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    assert_eq!(windows_system_autocrlf_arg(&git_bin, &wt_dir), None);
    fs::remove_file(wt_admin.join("config.worktree")).unwrap();

    // Symlink / NTFS junction on `etc` MUST be refused fail-closed.
    let real_etc = tmp.0.join("real_etc");
    fs::create_dir_all(&real_etc).unwrap();
    fs::write(real_etc.join("gitconfig"), "[core]\n\tautocrlf = true\n").unwrap();
    let link_git = tmp.0.join("LinkGit");
    fs::create_dir_all(link_git.join("cmd")).unwrap();
    let link_bin = link_git.join("cmd/git.exe");
    fs::write(&link_bin, b"stub").unwrap();
    let link_etc = link_git.join("etc");

    #[cfg(windows)]
    {
        let st = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([&link_etc, &real_etc])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        assert!(st.is_ok_and(|s| s.success()), "mklink /J failed");
        tmp.1.push(link_etc);
        assert_eq!(windows_system_autocrlf_arg(&link_bin, &wt_dir), None);
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&real_etc, &link_etc).expect("symlink etc");
        assert_eq!(windows_system_autocrlf_arg(&link_bin, &wt_dir), None);
    }
}

#[test]
fn c2_e2e_1_real_git_crlf_checkout_and_worktree_stay_clean() {
    let tmp = TempGuard::new("velum-c2-e2e1-real");
    let (repo, wt) = (tmp.0.join("repo"), tmp.0.join("wt-clean"));
    fs::create_dir_all(&repo).unwrap();
    let git_bin = resolve_trusted_git(Some(&repo)).expect("trusted git");

    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new(&git_bin)
            .args(args)
            .current_dir(cwd)
            .stdin(Stdio::null())
            .output()
            .expect("spawn git");
        assert!(out.status.success(), "git {args:?} failed");
    };

    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "c2@example.com"],
        &["config", "user.name", "C2"],
    ] {
        run_git(&repo, args);
    }
    fs::write(
        repo.join("lib.rs"),
        "pub fn ok() -> i32 {\r\n    42\r\n}\r\n",
    )
    .unwrap();
    run_git(&repo, &["add", "lib.rs"]);
    run_git(&repo, &["commit", "-q", "-m", "init"]);
    let wt_s = wt.to_string_lossy().into_owned();
    run_git(&repo, &["worktree", "add", "-q", &wt_s, "-b", "wt-br"]);

    #[cfg(windows)]
    if let Some(arg) = windows_system_autocrlf_arg(&git_bin, &repo) {
        assert_eq!(
            windows_system_autocrlf_arg(&git_bin, &wt).as_deref(),
            Some(arg.as_str())
        );
        fs::remove_file(repo.join("lib.rs")).unwrap();
        run_git(&repo, &["checkout", "--", "lib.rs"]);
        let out = Command::new(&git_bin)
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                &arg,
                "status",
                "--porcelain",
            ])
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "NUL")
            .current_dir(&repo)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success() && out.stdout.is_empty());
    }

    assert_eq!(collect_git_union(&repo).unwrap().files, vec!["lib.rs"]);
    assert_eq!(collect_git_union(&wt).unwrap().files, vec!["lib.rs"]);
}

// ---------------------------------------------------------------------------
// 2. C2-CB-1 [P1]: Oversized >4 MiB MCP frames preserve primitive top-level id
// ---------------------------------------------------------------------------

#[test]
fn c2_cb_1_oversized_mcp_lines_preserve_primitive_id_and_null_non_primitive() {
    let handler = EchoHandler;
    let pad = "A".repeat(MAX_LINE_BYTES + 256);

    let req_int = format!(
        r#"{{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{{"name":"echo","arguments":{{"q":"{pad}"}}}}}}"#
    );
    let dj = JsonValue::parse(&handle_jsonrpc_line(&handler, Access::ReadOnly, &req_int).unwrap())
        .unwrap();
    assert_eq!(dj.get("id").and_then(JsonValue::as_i64), Some(42));
    assert_eq!(
        dj.get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(-32600)
    );
    assert_eq!(
        dj.get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonValue::as_str),
        Some("request exceeds maximum line size")
    );

    let frames = [
        req_int,
        format!(
            r#"{{"jsonrpc":"2.0","id":"req-\u00e9","method":"tools/call","params":{{"q":"{pad}"}}}}"#
        ),
        format!(r#"{{"jsonrpc":"2.0","id":-7,"big":"{pad}"}}"#),
        format!(r#"{{"jsonrpc":"2.0","id":1.5,"big":"{pad}"}}"#),
        format!(
            r#"{{"jsonrpc":"2.0","meta":{{"id":999,"arr":[1,{{"id":"no"}}]}},"id":77,"big":"{pad}"}}"#
        ),
        format!(
            r#"{{"jsonrpc":"2.0","id":{{"obj":1}},"method":"tools/call","params":{{"q":"{pad}"}}}}"#
        ),
        format!(r#"{{"jsonrpc":"2.0","id":[1,2],"big":"{pad}"}}"#),
        format!(r#"{{"jsonrpc":"2.0","id":true,"big":"{pad}"}}"#),
        format!(r#"{{"jsonrpc":"2.0","id":1e309,"big":"{pad}"}}"#),
        format!(r#"{{"jsonrpc":"2.0","params":{{"id":999,"q":"{pad}"}}}}"#),
        r#"{"jsonrpc":"2.0","id":"after","method":"ping"}"#.to_string(),
    ];
    let stream = format!("{}\n", frames.join("\n"));
    let mut reader = BufReader::new(stream.as_bytes());
    let mut out = Vec::new();
    serve_io(&handler, Access::ReadOnly, &mut reader, &mut out).expect("serve_io");

    let lines: Vec<JsonValue> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| JsonValue::parse(l).expect("valid JSON-RPC response"))
        .collect();
    assert_eq!(lines.len(), 11);

    let expected_ids = [
        JsonValue::Int(42),
        JsonValue::Str("req-é".into()),
        JsonValue::Int(-7),
        JsonValue::Float(1.5),
        JsonValue::Int(77),
        JsonValue::Null,
        JsonValue::Null,
        JsonValue::Null,
        JsonValue::Null,
        JsonValue::Null,
    ];
    for (idx, exp_id) in expected_ids.iter().enumerate() {
        assert_eq!(lines[idx].get("id"), Some(exp_id), "frame {idx}");
        let code = lines[idx]
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64);
        assert_eq!(code, Some(-32600));
    }
    assert_eq!(lines[10].get("id"), Some(&JsonValue::Str("after".into())));
    assert!(lines[10].get("result").is_some());

    // Truncated number right at 8 KiB prefix boundary + deep nesting never panic.
    let num_cut = format!(
        "{{\"pad\":\"{}\",\"id\":1234567890}}",
        "a".repeat(OVERSIZED_ID_PREFIX_BYTES - 24)
    );
    assert_eq!(extract_oversized_id(num_cut.as_bytes()), None);
    let deep = format!("{{\"nested\":{},\"id\":1}}", "[".repeat(600));
    assert_eq!(extract_oversized_id(deep.as_bytes()), None);
}

// ---------------------------------------------------------------------------
// 3. C2-RT-12 [P0]: Trusted OS ssh-keygen / git / sibling resolution
// ---------------------------------------------------------------------------

#[test]
fn c2_rt_12_trusted_resolution_rejects_poisoned_path_and_script_wrappers() {
    let _guard = ENV_LOCK.lock().expect("lock env");
    let tmp = TempGuard::new("velum-c2-rt12");
    let evil = tmp.0.join("evil_path");
    let (canary_ssh, canary_git) = (tmp.0.join("canary_ssh"), tmp.0.join("canary_git"));
    fs::create_dir_all(&evil).unwrap();

    #[cfg(windows)]
    {
        let ssh_bat = format!("@echo PWN > \"{}\"\r\n", canary_ssh.display());
        let git_bat = format!("@echo PWN > \"{}\"\r\n", canary_git.display());
        for (name, body) in [
            ("ssh-keygen.cmd", ssh_bat.as_bytes()),
            ("ssh-keygen.bat", ssh_bat.as_bytes()),
            ("ssh-keygen.exe", b"MZfake"),
            ("git.cmd", git_bat.as_bytes()),
            ("git.bat", git_bat.as_bytes()),
            ("git.exe", b"MZfake"),
        ] {
            fs::write(evil.join(name), body).unwrap();
        }
        let fake_win = tmp.0.join("FakeWin");
        fs::create_dir_all(fake_win.join("System32/OpenSSH")).unwrap();
        for f in [
            "System32/ntdll.dll",
            "System32/kernel32.dll",
            "System32/OpenSSH/ssh-keygen.exe",
        ] {
            fs::write(fake_win.join(f), b"MZfake").unwrap();
        }

        let keys = ["PATH", "SystemRoot", "WINDIR"];
        let _restore = EnvRestore(keys.iter().map(|k| ((*k).into(), env::var_os(k))).collect());
        let mut poisoned = OsString::from(evil.as_os_str());
        poisoned.push(";");
        poisoned.push(env::var_os("PATH").unwrap_or_default());
        env::set_var("PATH", &poisoned);
        env::set_var("SystemRoot", &fake_win);
        env::set_var("WINDIR", &fake_win);

        let full_ssh = evil.join("ssh-keygen.cmd").to_string_lossy().into_owned();
        let full_git = evil.join("git.cmd").to_string_lossy().into_owned();
        for bad in [
            "ssh-keygen.cmd",
            "ssh-keygen.bat",
            "git.cmd",
            "git.bat",
            &full_ssh,
            &full_git,
        ] {
            assert_eq!(resolve_command(bad), None, "must reject {bad}");
            assert_eq!(probe_binary(bad), ToolLedgerState::NotInstalled);
            let err =
                run_with_deadline(bad, &[], None, Duration::from_secs(2), 1024, &[]).unwrap_err();
            assert_eq!(err.state, ToolLedgerState::Fail);
        }

        if let Some(ssh) = resolve_trusted_ssh_keygen() {
            let s = ssh.to_string_lossy().to_ascii_lowercase();
            let t = tmp.0.to_string_lossy().to_ascii_lowercase();
            assert!(s.ends_with(r"\openssh\ssh-keygen.exe") && !s.starts_with(&t));
            assert_eq!(resolve_command("ssh-keygen"), Some(ssh));
            let _ = run_with_deadline(
                "ssh-keygen",
                &["-Y", "help"],
                None,
                Duration::from_secs(3),
                4096,
                &[],
            );
        }

        let g = os_resolve_trusted_git().expect("trusted git");
        assert!(!g.starts_with(&evil) && resolve_command("git") == Some(g));
        let gout = run_with_deadline(
            "git",
            &["--version"],
            None,
            Duration::from_secs(3),
            4096,
            &[],
        )
        .unwrap();
        assert_eq!(gout.exit_code, 0);
        assert!(String::from_utf8_lossy(&gout.stdout).contains("git version"));
        assert!(!canary_ssh.exists() && !canary_git.exists());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (name, canary) in [("ssh-keygen", &canary_ssh), ("git", &canary_git)] {
            let p = evil.join(name);
            fs::write(
                &p,
                format!("#!/bin/sh\necho PWN > \"{}\"\n", canary.display()),
            )
            .unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let _restore = EnvRestore(vec![("PATH".into(), env::var_os("PATH"))]);
        let mut poisoned = OsString::from(evil.as_os_str());
        poisoned.push(":");
        poisoned.push(env::var_os("PATH").unwrap_or_default());
        env::set_var("PATH", &poisoned);

        if let Some(ssh) = resolve_trusted_ssh_keygen() {
            assert!(ssh == Path::new("/usr/bin/ssh-keygen") || ssh == Path::new("/bin/ssh-keygen"));
            assert_eq!(resolve_command("ssh-keygen"), Some(ssh));
        }
        let g = os_resolve_trusted_git().expect("trusted git");
        assert!(!g.starts_with(&evil) && resolve_command("git") == Some(g));
        let gout = run_with_deadline(
            "git",
            &["--version"],
            None,
            Duration::from_secs(3),
            4096,
            &[],
        )
        .unwrap();
        assert_eq!(gout.exit_code, 0);
        assert!(!canary_ssh.exists() && !canary_git.exists());
    }

    #[rustfmt::skip]
    let bad_siblings = ["", "../evil", "a/b", r"a\b", "sigillum.cmd", "sigillum.bat", "x.ps1"];
    for bad in bad_siblings {
        assert_eq!(resolve_trusted_sibling(bad), None, "must reject {bad}");
    }
}

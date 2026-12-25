//! Regression tests for Meta-Review #2 Velum findings (`MR2-S-15`).
//!
//! Verifies UTF-8 BOM stripping, bare boolean `[core] autocrlf` keys, main-worktree
//! `extensions.worktreeConfig` + `.git/config.worktree` discovery, and pre-canonicalisation
//! symlink/reparse-point refusal in `velum_core::git_config`.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{env, fs};

use velum::velum_core::{
    crypto::id_hex,
    git_config::{parse_core_autocrlf, windows_system_autocrlf_arg},
    git_union::resolve_trusted_git,
};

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

fn setup_fake_git(root: &Path, system_gitconfig: &str) -> PathBuf {
    fs::create_dir_all(root.join("cmd")).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    let git_bin = root.join("cmd/git.exe");
    fs::write(&git_bin, b"stub").unwrap();
    fs::write(root.join("etc/gitconfig"), system_gitconfig).unwrap();
    git_bin
}

#[test]
fn mr2_s15_bom_and_bare_boolean_autocrlf_in_local_and_system_configs() {
    // Direct parser: UTF-8 BOM + bare boolean keys + inline + comment stripping + override order.
    let cases = [
        ("\u{FEFF}[core]\n\tautocrlf = true\n", Some("true")),
        ("\u{FEFF}[core]\r\n\tautocrlf = false\r\n", Some("false")),
        ("\u{FEFF}[core]\n\tautocrlf\n", Some("true")),
        ("\u{FEFF}[CORE] AUTOCRLF ; comment\n", Some("true")),
        ("\u{FEFF}[core]\n\tautocrlf # foo = false\n", Some("true")),
        ("[core]\n\tautocrlf = false\n\tautocrlf\n", Some("true")),
        ("[core]\n\tautocrlf\n\tautocrlf = input\n", Some("input")),
        ("\u{FEFF}[core \"sub\"]\n\tautocrlf\n", None),
    ];
    for (cfg, exp) in cases {
        assert_eq!(parse_core_autocrlf(cfg), exp, "cfg={cfg:?}");
    }

    let tmp = TempGuard::new("velum-mr2-bom-bare");
    // System etc/gitconfig with UTF-8 BOM + bare `autocrlf` returns `core.autocrlf=true`.
    let git_bin = setup_fake_git(&tmp.0.join("Git"), "\u{FEFF}[core]\n\tautocrlf\n");
    let repo = tmp.0.join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(repo.join(".git/config"), "[core]\n\tfilemode = false\n").unwrap();
    assert_eq!(
        windows_system_autocrlf_arg(&git_bin, &repo).as_deref(),
        Some("core.autocrlf=true")
    );

    // Local .git/config with UTF-8 BOM + `[core] autocrlf = false` suppresses system lookup.
    fs::write(
        repo.join(".git/config"),
        "\u{FEFF}[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    assert_eq!(windows_system_autocrlf_arg(&git_bin, &repo), None);

    // Local .git/config with bare boolean `autocrlf` (with and without BOM) suppresses system lookup.
    fs::write(repo.join(".git/config"), "[core]\n\tautocrlf\n").unwrap();
    assert_eq!(windows_system_autocrlf_arg(&git_bin, &repo), None);
    fs::write(
        repo.join(".git/config"),
        "\u{FEFF}[core]\r\n\tautocrlf # bare true\r\n",
    )
    .unwrap();
    assert_eq!(windows_system_autocrlf_arg(&git_bin, &repo), None);
}

#[test]
fn mr2_s15_main_worktree_extensions_worktree_config() {
    let tmp = TempGuard::new("velum-mr2-main-wtcfg");
    let git_bin = setup_fake_git(&tmp.0.join("Git"), "[core]\n\tautocrlf = true\n");
    let repo = tmp.0.join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();

    // Without `extensions.worktreeConfig`, a stray `.git/config.worktree` is ignored in main worktrees.
    fs::write(repo.join(".git/config"), "[core]\n\tfilemode = false\n").unwrap();
    fs::write(
        repo.join(".git/config.worktree"),
        "[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    assert_eq!(
        windows_system_autocrlf_arg(&git_bin, &repo).as_deref(),
        Some("core.autocrlf=true")
    );

    // Subsection `[extensions "sub"]` or explicit `false` override MUST NOT enable config.worktree.
    for disabled_cfg in [
        "[extensions \"sub\"]\n\tworktreeConfig = true\n",
        "[extensions]\n\tworktreeConfig = true\n\tworktreeConfig = false\n",
        "[extensions]\n\tworktreeConfig = off\n",
    ] {
        fs::write(repo.join(".git/config"), disabled_cfg).unwrap();
        assert_eq!(
            windows_system_autocrlf_arg(&git_bin, &repo).as_deref(),
            Some("core.autocrlf=true"),
            "cfg={disabled_cfg:?}"
        );
    }

    // Enabling `extensions.worktreeConfig` (explicit true, yes/on/1, bare, BOM, inline)
    // causes main-worktree `.git/config.worktree` to suppress system `core.autocrlf`.
    for enabled_cfg in [
        "[extensions]\n\tworktreeConfig = true\n",
        "\u{FEFF}[extensions]\n\tworktreeConfig = \"true\" # enabled\n",
        "[extensions]\n\tworktreeConfig\n",
        "\u{FEFF}[EXTENSIONS] WORKTREECONFIG\n",
        "[extensions]\n\tworktreeConfig = false\n\tworktreeConfig = 1\n",
    ] {
        fs::write(repo.join(".git/config"), enabled_cfg).unwrap();
        fs::write(
            repo.join(".git/config.worktree"),
            "\u{FEFF}[core]\n\tautocrlf = false\n",
        )
        .unwrap();
        assert_eq!(
            windows_system_autocrlf_arg(&git_bin, &repo),
            None,
            "cfg={enabled_cfg:?}"
        );

        // Bare `autocrlf` in `.git/config.worktree` also suppresses system `core.autocrlf`.
        fs::write(
            repo.join(".git/config.worktree"),
            "\u{FEFF}[core]\n\tautocrlf\n",
        )
        .unwrap();
        assert_eq!(
            windows_system_autocrlf_arg(&git_bin, &repo),
            None,
            "bare wt cfg={enabled_cfg:?}"
        );
    }

    // When `extensions.worktreeConfig = true` is set but `.git/config.worktree` does NOT set
    // `core.autocrlf` (or is absent), system `core.autocrlf` is still returned.
    fs::write(
        repo.join(".git/config"),
        "[extensions]\n\tworktreeConfig = true\n",
    )
    .unwrap();
    fs::write(
        repo.join(".git/config.worktree"),
        "[core]\n\tfilemode = false\n",
    )
    .unwrap();
    assert_eq!(
        windows_system_autocrlf_arg(&git_bin, &repo).as_deref(),
        Some("core.autocrlf=true")
    );
    fs::remove_file(repo.join(".git/config.worktree")).unwrap();
    assert_eq!(
        windows_system_autocrlf_arg(&git_bin, &repo).as_deref(),
        Some("core.autocrlf=true")
    );
}

#[test]
fn mr2_s15_real_git_main_worktree_config_and_reparse_guards() {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut tmp = TempGuard::new("velum-mr2-real-git");
    let repo = tmp.0.join("repo");
    fs::create_dir_all(&repo).unwrap();
    let real_git = resolve_trusted_git(Some(&repo)).expect("trusted git");
    let fake_git = setup_fake_git(&tmp.0.join("FakeGit"), "[core]\n\tautocrlf = true\n");

    let run_git = |args: &[&str]| {
        let out = Command::new(&real_git)
            .args(args)
            .current_dir(&repo)
            .stdin(Stdio::null())
            .output()
            .expect("spawn git");
        assert!(out.status.success(), "git {args:?} failed");
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "extensions.worktreeConfig", "true"]);
    assert_eq!(
        windows_system_autocrlf_arg(&fake_git, &repo).as_deref(),
        Some("core.autocrlf=true")
    );

    // Real `git config --worktree core.autocrlf false` writes `.git/config.worktree` in main worktree.
    run_git(&["config", "--worktree", "core.autocrlf", "false"]);
    assert!(repo.join(".git/config.worktree").is_file());
    assert_eq!(windows_system_autocrlf_arg(&fake_git, &repo), None);

    // Pre-canonicalisation symlink/junction refusal on intermediate gitdir parent & git_bin parent.
    let target_dir = tmp.0.join("real_admin");
    fs::create_dir_all(target_dir.join("worktrees/wt-j")).unwrap();
    fs::write(target_dir.join("config"), "[core]\n\tfilemode = false\n").unwrap();
    let link_parent = tmp.0.join("link_admin");
    let wt_repo = tmp.0.join("wt_repo");
    fs::create_dir_all(&wt_repo).unwrap();
    fs::write(
        wt_repo.join(".git"),
        "gitdir: ../link_admin/worktrees/wt-j\n",
    )
    .unwrap();

    let real_cmd = tmp.0.join("FakeGit").join("cmd");
    let link_git_root = tmp.0.join("LinkCmdGit");
    fs::create_dir_all(link_git_root.join("etc")).unwrap();
    fs::write(
        link_git_root.join("etc").join("gitconfig"),
        "[core]\n\tautocrlf = true\n",
    )
    .unwrap();
    let link_cmd = link_git_root.join("cmd");

    let plain_repo = tmp.0.join("plain");
    fs::create_dir_all(plain_repo.join(".git")).unwrap();
    fs::write(
        plain_repo.join(".git").join("config"),
        "[core]\n\tfilemode = false\n",
    )
    .unwrap();

    // Oversized (>64 KiB) `.git/config.worktree` with `extensions.worktreeConfig = true` fails closed.
    let big_wt_repo = tmp.0.join("big_wt");
    fs::create_dir_all(big_wt_repo.join(".git")).unwrap();
    fs::write(
        big_wt_repo.join(".git").join("config"),
        "[extensions]\n\tworktreeConfig = true\n",
    )
    .unwrap();
    fs::write(
        big_wt_repo.join(".git").join("config.worktree"),
        format!("[core]\n\tfilemode = false\n# {}\n", "x".repeat(70 * 1024)),
    )
    .unwrap();
    assert_eq!(windows_system_autocrlf_arg(&fake_git, &big_wt_repo), None);

    #[cfg(windows)]
    {
        for (link, target) in [(&link_parent, &target_dir), (&link_cmd, &real_cmd)] {
            let st = Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .args([link, target])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            assert!(st.is_ok_and(|s| s.success()), "mklink /J failed");
            tmp.1.push(link.clone());
        }
        // Intermediate junction in `gitdir:` MUST fail closed (`None`).
        assert_eq!(windows_system_autocrlf_arg(&fake_git, &wt_repo), None);
        // Junction on `git_bin`'s parent directory MUST fail closed before canonicalisation.
        assert_eq!(
            windows_system_autocrlf_arg(&link_cmd.join("git.exe"), &plain_repo),
            None
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&target_dir, &link_parent).expect("symlink admin");
        std::os::unix::fs::symlink(&real_cmd, &link_cmd).expect("symlink cmd");
        assert_eq!(windows_system_autocrlf_arg(&fake_git, &wt_repo), None);
        assert_eq!(
            windows_system_autocrlf_arg(&link_cmd.join("git.exe"), &plain_repo),
            None
        );
    }
}

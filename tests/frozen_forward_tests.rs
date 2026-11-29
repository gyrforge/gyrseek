//! What is actually forwarded after a clear lockfile scan, observed with a stand-in package manager
//! that records its arguments. Every locked package is listed in `internal_package_exemptions`, so
//! the scan needs neither Docker nor the network.
mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Runs `gyrseek <args>` in `dir` with a fake `<args[0]>` first on PATH; returns the exit code,
/// gyrseek's output and the arguments the fake manager received (None if it never ran).
fn run(dir: &Path, args: &[&str]) -> (Option<i32>, String, Option<Vec<String>>) {
    let shim = dir.join("shim");
    fs::create_dir_all(&shim).unwrap();
    let record = dir.join("recorded-args");
    let _ = fs::remove_file(&record);
    let script = shim.join(args[0]);
    fs::write(&script, "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$RECORD\"\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        shim.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = common::gyrseek()
        .args(args)
        // This file's subject is what gyrseek forwards after a clear scan, so it has to opt
        // in to forwarding: without --allow-run a clear scan reports the vetted
        // command and installs nothing, and the shim would record no arguments at all.
        .arg("--allow-run")
        .current_dir(dir)
        .env("PATH", path)
        .env("RECORD", &record)
        .env("GYRSEEK_TEST_BYPASS_RUNNER_INIT", "1")
        .output()
        .expect("gyrseek process should run");
    let seen = fs::read_to_string(&record)
        .ok()
        .map(|s| s.lines().map(str::to_string).collect());
    (
        output.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
        seen,
    )
}

/// `run`, but without `--allow-run`, to observe the default.
fn run_without_opt_in(dir: &Path, args: &[&str]) -> (Option<i32>, String, Option<Vec<String>>) {
    let shim = dir.join("shim");
    fs::create_dir_all(&shim).unwrap();
    let record = dir.join("recorded-args");
    let _ = fs::remove_file(&record);
    let script = shim.join(args[0]);
    fs::write(&script, "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$RECORD\"\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        shim.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = common::gyrseek()
        .args(args)
        .current_dir(dir)
        .env("PATH", path)
        .env("RECORD", &record)
        // Same as `run`: the sandbox runner is never needed here (every package is exempt), and
        // without this the scan dies in `docker_preflight` wherever Docker is absent — which is
        // exactly what the macOS CI job is.
        .env("GYRSEEK_TEST_BYPASS_RUNNER_INIT", "1")
        .output()
        .expect("gyrseek runs");
    let seen = fs::read_to_string(&record)
        .ok()
        .map(|s| s.lines().map(str::to_string).collect());
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        seen,
    )
}

fn project(files: &[(&str, &str)], exempt: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in files {
        fs::write(dir.path().join(name), content).unwrap();
    }
    fs::write(
        dir.path().join("gyrseek.yaml"),
        format!("internal_package_exemptions:\n  - {exempt}\n"),
    )
    .unwrap();
    dir
}

const UV_LOCK: &str = "version = 1\n\n[[package]]\nname = \"six\"\nversion = \"1.16.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n";

#[test]
fn uv_sync_is_forwarded_with_locked() {
    let dir = project(&[("uv.lock", UV_LOCK)], "six");
    let (code, out, seen) = run(dir.path(), &["uv", "sync", "--no-dev"]);
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(seen.unwrap(), ["sync", "--locked", "--no-dev"], "{out}");
    assert!(out.contains("Installing exactly what was scanned"), "{out}");
}

#[test]
fn uv_sync_that_is_already_locked_or_frozen_is_forwarded_as_typed() {
    let dir = project(&[("uv.lock", UV_LOCK)], "six");
    for flag in ["--locked", "--frozen"] {
        let (code, out, seen) = run(dir.path(), &["uv", "sync", flag]);
        assert_eq!(code, Some(0), "{out}");
        assert_eq!(seen.unwrap(), ["sync", flag], "{out}");
        assert!(
            !out.contains("Installing exactly what was scanned"),
            "{out}"
        );
    }
}

#[test]
fn uv_sync_that_picks_new_versions_is_refused_before_the_scan_and_never_forwarded() {
    let dir = project(&[("uv.lock", UV_LOCK)], "six");
    for flag in ["--upgrade", "-U", "--upgrade-package=six"] {
        let (code, out, seen) = run(dir.path(), &["uv", "sync", flag]);
        assert_eq!(code, Some(1), "{flag}: {out}");
        assert!(
            out.contains("uv.lock it scanned") && !out.contains("Testing"),
            "{flag}: {out}"
        );
        assert!(seen.is_none(), "{flag}: the package manager must not run");
    }
}

#[test]
fn npm_install_is_forwarded_as_npm_ci() {
    let lock = r#"{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}"#;
    let dir = project(&[("package-lock.json", lock)], "left-pad");
    for (args, expected) in [
        (&["npm", "install"][..], &["ci"][..]),
        (&["npm", "i", "--omit=dev"], &["ci", "--omit=dev"]),
        (&["npm", "ci"], &["ci"]),
    ] {
        let (code, out, seen) = run(dir.path(), args);
        assert_eq!(code, Some(0), "{args:?}: {out}");
        assert_eq!(seen.unwrap(), expected, "{args:?}: {out}");
    }
}

#[test]
fn pnpm_install_is_forwarded_with_frozen_lockfile() {
    let lock = "lockfileVersion: '9.0'\npackages:\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-a}\nsnapshots: {}\n";
    let dir = project(&[("pnpm-lock.yaml", lock)], "left-pad");
    let (code, out, seen) = run(dir.path(), &["pnpm", "install", "--prod"]);
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(
        seen.unwrap(),
        ["install", "--frozen-lockfile", "--prod"],
        "{out}"
    );
}

#[test]
fn only_what_was_checked_is_installed_and_only_when_asked() {
    // The whole point of the opt-in: with it, the command that runs is the frozen one, so the
    // package manager installs exactly the locked versions the scan compared and cannot
    // re-resolve anything it did not see. Without it, nothing runs at all.
    let lock = r#"{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}"#;
    let dir = project(&[("package-lock.json", lock)], "left-pad");

    // Default: a clear report, the vetted command named, and the manager never invoked.
    let (code, out, seen) = run_without_opt_in(dir.path(), &["npm", "install"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("Clear behavioral report"), "{out}");
    assert!(out.contains("Not running"), "{out}");
    assert!(
        seen.is_none(),
        "the package manager must not run without the opt-in: {seen:?}"
    );
    // The command it reports is the frozen one it would have run, not the one typed.
    assert!(
        out.contains("npm ci"),
        "the vetted command must be shown: {out}"
    );

    // Opted in: the same frozen command is what actually runs.
    let (code, out, seen) = run(dir.path(), &["npm", "install"]);
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(
        seen.expect("the manager must run once asked"),
        ["ci"],
        "only the locked, scanned versions may be installed: {out}"
    );
}

/// `run_without_opt_in`, but with the given extra lines in `gyrseek.yaml`.
fn run_with_config(
    dir: &Path,
    args: &[&str],
    config: &str,
) -> (Option<i32>, String, Option<Vec<String>>) {
    let existing = fs::read_to_string(dir.join("gyrseek.yaml")).unwrap_or_default();
    fs::write(dir.join("gyrseek.yaml"), format!("{existing}{config}")).unwrap();
    run_without_opt_in(dir, args)
}

/// The config key is the standing form of the flag, for an operator who has decided once that a
/// clear report may act. It has to reach the gate on its own — it is parsed in one place and
/// used in another — and it must announce itself, so nobody inherits a repository that installs
/// on a clear scan without saying so.
#[test]
fn the_config_key_runs_the_install_without_the_flag_and_says_so() {
    let lock = r#"{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}"#;

    // Written out but switched off: still a scanner, exactly as if the key were absent.
    let dir = project(&[("package-lock.json", lock)], "left-pad");
    let (code, out, seen) = run_with_config(dir.path(), &["npm", "install"], "allow_run: false\n");
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("Not running"), "{out}");
    assert!(
        seen.is_none(),
        "allow_run: false must run nothing: {seen:?}"
    );

    // Switched on: the frozen command runs although no flag was given, and the notice is printed.
    let dir = project(&[("package-lock.json", lock)], "left-pad");
    let (code, out, seen) = run_with_config(dir.path(), &["npm", "install"], "allow_run: true\n");
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(
        seen.expect("the config key alone must be enough"),
        ["ci"],
        "{out}"
    );
    assert!(
        out.contains("allow_run is set in the config"),
        "a standing opt-in must never be silent: {out}"
    );
}

/// A clear scan now ends by printing the command it vetted for the operator to run themselves,
/// so that line has to survive a copy and paste. The shell is the judge: it gets the printed
/// line and has to hand back the arguments gyrseek was given.
#[test]
fn the_reported_command_can_be_pasted_into_a_shell() {
    let dir = project(&[], "six");
    let (code, out, seen) = run_without_opt_in(
        dir.path(),
        &[
            "pip",
            "install",
            "six==1.16.0",
            "--target",
            "/tmp/site packages",
        ],
    );
    assert_eq!(code, Some(0), "{out}");
    assert!(seen.is_none(), "{seen:?}");

    let line = out
        .lines()
        .find(|l| l.trim_start().starts_with("pip install"))
        .unwrap_or_else(|| panic!("the vetted command must be printed: {out}"))
        .trim();
    let back = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("printf '%s\\n' {line}"))
        .output()
        .expect("sh runs");
    assert_eq!(
        String::from_utf8_lossy(&back.stdout)
            .lines()
            .collect::<Vec<_>>(),
        [
            "pip",
            "install",
            "six==1.16.0",
            "--target",
            "/tmp/site packages"
        ],
        "a shell must read the printed line back as the scanned arguments: {line}"
    );
}

/// The text between the backticks of `line`, read back by a real shell as an argument list.
fn shell_reads_back(line: &str) -> Vec<String> {
    let quoted = line
        .split('`')
        .nth(1)
        .unwrap_or_else(|| panic!("no backticked command in: {line}"));
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("printf '%s\\n' {quoted}"))
        .output()
        .expect("sh runs");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

/// The reported command is printed to stdout, and so into a CI log. A URL argument can carry an
/// access token or a password — a mirror URL expanded from a secret, for instance — so it is
/// reduced to host and file exactly as a refusal is, and the operator is told that it was.
#[test]
fn the_reported_command_does_not_repeat_a_credential_from_a_url_argument() {
    let dir = project(&[], "lodash");
    fs::write(
        dir.path().join("gyrseek.yaml"),
        "internal_package_exemptions:\n  - lodash\ntrusted_index_hosts:\n  - nexus.corp.example\n",
    )
    .unwrap();
    let (code, out, seen) = run_without_opt_in(
        dir.path(),
        &[
            "npm",
            "install",
            "lodash",
            "--registry",
            "https://user:s3cr3t@nexus.corp.example/simple?token=abc123",
        ],
    );
    assert_eq!(code, Some(0), "{out}");
    assert!(seen.is_none(), "{seen:?}");
    assert!(
        !out.contains("s3cr3t") && !out.contains("abc123"),
        "the reported command must not repeat the credential: {out}"
    );
    assert!(
        out.contains("nexus.corp.example"),
        "the host must still be shown: {out}"
    );
    assert!(
        out.contains("put the original back"),
        "the operator must be told the URL was reduced: {out}"
    );

    // The note is only for a command that was actually reduced. An ordinary command has to stay
    // copy-and-paste ready, with nothing added that reads like a warning about it — and a URL
    // carrying no credential is an ordinary command: reducing it would hide nothing and cost the
    // operator a URL they need back, trailing slash and all.
    let dir = project(&[], "lodash");
    for args in [
        &["npm", "install", "lodash@4.17.21"][..],
        &[
            "npm",
            "install",
            "lodash@4.17.21",
            "--registry",
            "https://registry.npmjs.org/",
        ],
    ] {
        let (code, out, _) = run_without_opt_in(dir.path(), args);
        assert_eq!(code, Some(0), "{out}");
        assert!(
            out.contains(&args[1..].join(" ")) && !out.contains("put the original back"),
            "{args:?} must be printed as typed, with no note: {out}"
        );
    }
}

/// gyrseek prints a command in three more places than the report a clear scan ends with: the
/// two "installing exactly what was scanned" notices and the cannot-compare refusal. All four go
/// through the same quoting, so all four are checked the same way — by handing the line to a
/// shell. A notice that misstates the argument boundaries would have the operator believe a
/// different command was vetted than the one that runs.
#[test]
fn every_printed_command_survives_a_shell() {
    let npm_lock = r#"{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}"#;

    // The uv sync freeze notice: `--locked` is added, and the typed arguments are kept.
    let dir = project(&[("uv.lock", UV_LOCK)], "six");
    let (_, out, seen) = run_without_opt_in(dir.path(), &["uv", "sync", "--cache-dir", "/tmp/c d"]);
    assert!(seen.is_none(), "{seen:?}");
    let line = out
        .lines()
        .find(|l| l.contains("Installing exactly what was scanned"))
        .unwrap_or_else(|| panic!("{out}"));
    assert_eq!(
        shell_reads_back(line),
        ["uv", "sync", "--locked", "--cache-dir", "/tmp/c d"],
        "{line}"
    );

    // The npm freeze notice: `install` becomes `ci`, and the typed arguments are kept.
    let dir = project(&[("package-lock.json", npm_lock)], "left-pad");
    let (_, out, seen) = run_without_opt_in(dir.path(), &["npm", "install", "--cache", "/tmp/c d"]);
    assert!(seen.is_none(), "{seen:?}");
    let line = out
        .lines()
        .find(|l| l.contains("Installing exactly what was scanned"))
        .unwrap_or_else(|| panic!("{out}"));
    assert_eq!(
        shell_reads_back(line),
        ["npm", "ci", "--cache", "/tmp/c d"],
        "{line}"
    );

    // The cannot-compare refusal names the whole typed command.
    let dir = project(&[], "left-pad");
    let (code, out, seen) = run_without_opt_in(dir.path(), &["npm", "install", "./my dep"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(seen.is_none(), "{seen:?}");
    let line = out
        .lines()
        .find(|l| l.contains("cannot compare"))
        .unwrap_or_else(|| panic!("{out}"));
    assert_eq!(
        shell_reads_back(line),
        ["npm", "install", "./my dep"],
        "{line}"
    );
}

/// A target with no published version history is refused rather than installed uncompared, and
/// the opt-in does not buy one: `--allow-run` says "run what you checked", and this was never
/// checked. The mixed command is the case that used to slip through — the registry package was
/// scanned, the report came back clear, and the local path was installed beside it.
#[test]
fn an_uncomparable_target_is_refused_with_or_without_the_opt_in() {
    for opted_in in [false, true] {
        let dir = project(
            &[("package.json", r#"{"dependencies":{"left-pad":"^1.3.0"}}"#)],
            "left-pad",
        );
        let args = ["npm", "install", "left-pad@1.3.0", "./dep"];
        let (code, out, seen) = if opted_in {
            run(dir.path(), &args)
        } else {
            run_without_opt_in(dir.path(), &args)
        };
        assert_eq!(code, Some(1), "opted_in={opted_in}: {out}");
        assert!(out.contains("cannot compare"), "{out}");
        assert!(out.contains("./dep"), "the target must be named: {out}");
        assert!(
            seen.is_none(),
            "nothing may be installed, opted in or not: {seen:?}"
        );
        // And nothing is scanned either: a clear report on the registry half would have said
        // nothing about the half that cannot be compared.
        assert!(
            !out.contains("Testing"),
            "the refusal comes before the scan: {out}"
        );
    }
}

const POETRY_LOCK: &str = "[[package]]\nname = \"six\"\nversion = \"1.16.0\"\ndescription = \"\"\noptional = false\npython-versions = \"*\"\nfiles = []\n";

#[test]
fn every_post_scan_path_respects_the_opt_in() {
    // Regression guard. The opt-in was first wired into the `bulk_scan!` branch only, so the
    // five lockfile paths below still installed without it: `uv lock`, `uv sync`,
    // `poetry install`, `poetry lock` and the single-package path each had their own
    // "Forwarding command safely" site. CI caught it, not a test. Every path that forwards
    // after a clear scan must leave the package manager unrun unless asked.
    let cases: Vec<(&str, Vec<&str>, &str, &str)> = vec![
        // (lockfile name, command, lockfile body, exempt package)
        (
            "package-lock.json",
            vec!["npm", "install"],
            r#"{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}"#,
            "left-pad",
        ),
        (
            "pnpm-lock.yaml",
            vec!["pnpm", "install"],
            "lockfileVersion: '9.0'\npackages:\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-a}\nsnapshots: {}\n",
            "left-pad",
        ),
        ("uv.lock", vec!["uv", "sync"], UV_LOCK, "six"),
        ("uv.lock", vec!["uv", "lock"], UV_LOCK, "six"),
        ("poetry.lock", vec!["poetry", "install"], POETRY_LOCK, "six"),
        ("poetry.lock", vec!["poetry", "lock"], POETRY_LOCK, "six"),
    ];

    for (lockfile, cmd, body, exempt) in cases {
        let dir = project(&[(lockfile, body)], exempt);
        let (code, out, seen) = run_without_opt_in(dir.path(), &cmd);
        assert_eq!(code, Some(0), "{cmd:?}: {out}");
        assert!(
            out.contains("Not running"),
            "{cmd:?} must report the gate, got: {out}"
        );
        assert!(
            seen.is_none(),
            "{cmd:?} must not run the package manager without the opt-in, saw: {seen:?}"
        );

        // And with the opt-in it does run, so the gate is not simply breaking the path.
        let (code, out, seen) = run(dir.path(), &cmd);
        assert_eq!(code, Some(0), "{cmd:?}: {out}");
        assert!(
            seen.is_some(),
            "{cmd:?} must run the package manager once asked, got: {out}"
        );
    }
}

#[test]
fn a_passthrough_runs_nothing_without_the_opt_in() {
    // gyrseek is a scanner: a command it does not scan is still the package manager running,
    // so it needs the same opt-in. These three install nothing and were previously forwarded
    // unconditionally, which meant gyrseek ran a package manager nobody asked it to run.
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["npm", "install", "--package-lock-only"], "npm"),
        (vec!["pnpm", "install", "--lockfile-only"], "pnpm"),
        (vec!["uv", "venv"], "uv"),
    ];

    for (cmd, manager) in cases {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"t","version":"1.0.0"}"#,
        )
        .unwrap();

        let (code, out, seen) = run_without_opt_in(dir.path(), &cmd);
        assert_eq!(code, Some(0), "{cmd:?}: {out}");
        assert!(
            out.contains(&format!("Not running {manager}")),
            "{cmd:?} must say it is not running {manager}, got: {out}"
        );
        assert!(
            seen.is_none(),
            "{cmd:?} must not reach the package manager without the opt-in, saw: {seen:?}"
        );

        // And the advice must point away from gyrseek, not back into it.
        assert!(
            out.contains("Run that yourself"),
            "{cmd:?} must tell the operator to run it themselves, got: {out}"
        );

        // With the opt-in the passthrough works as before.
        let (code, out, seen) = run(dir.path(), &cmd);
        assert_eq!(code, Some(0), "{cmd:?}: {out}");
        assert!(
            seen.is_some(),
            "{cmd:?} must reach the package manager once asked, got: {out}"
        );
    }
}

mod common;

use std::process::Command;

use std::fs;

fn pnpm_command(args: &[&str]) -> Command {
    let mut command = common::gyrseek();
    command
        .args(args)
        .env("GYRSEEK_TEST_BYPASS_RUNNER_INIT", "1")
        .env("GYRSEEK_TEST_FORCE_RELEASES_LAST_24H", "0");
    command
}

#[test]
fn pnpm_add_reaches_scan_branch() {
    let output = pnpm_command(&["pnpm", "add", "left-pad"])
        .output()
        .expect("gyrseek process should run");

    assert_eq!(output.status.code(), Some(1));

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("'add' detected. Testing 1 package(s)")
            || stdout.contains("Sandbox execution failed"),
        "expected pnpm add to reach the package scan branch, got: {stdout}"
    );
    assert!(
        !stdout.contains("Unrecognized manager"),
        "pnpm add must not be rejected as an unsupported manager, got: {stdout}"
    );
}

#[test]
fn pnpm_install_scans_the_lockfile_not_package_json() {
    let dir = tempfile::tempdir().expect("temp dir should be created");
    // package.json holds a range; only the lockfile says what is installed.
    fs::write(
        dir.path().join("package.json"),
        r#"{"dependencies":{"left-pad":"^1.3.0"}}"#,
    )
    .expect("package.json should be written");
    fs::write(
        dir.path().join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\npackages:\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-a}\n  is-odd@3.0.1:\n    resolution: {integrity: sha512-b}\nsnapshots: {}\n",
    )
    .expect("lockfile should be written");

    let output = pnpm_command(&["pnpm", "install"])
        .current_dir(dir.path())
        .output()
        .expect("gyrseek process should run");

    assert_eq!(output.status.code(), Some(1));

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("'install' detected. Testing 2 package(s)"),
        "expected pnpm install to scan the 2 locked packages, got: {stdout}"
    );
}

#[test]
fn pnpm_add_only_non_registry_specs_is_refused_without_scanning_package_json() {
    let dir = tempfile::tempdir().expect("temp dir should be created");
    // Even if a package.json with dependencies exists, non-registry targets must NOT scan it!
    fs::write(
        dir.path().join("package.json"),
        r#"{"dependencies":{"left-pad":"^1.3.0"}}"#,
    )
    .expect("package.json should be written");

    let output = pnpm_command(&["pnpm", "add", "file:../local-pkg"])
        .current_dir(dir.path())
        .output()
        .expect("gyrseek process should run");

    let stdout = String::from_utf8_lossy(&output.stdout);
    // A `file:` target has no published version history, so there is nothing to compare it
    // against and gyrseek refuses rather than installing it blind (FIXED #520, reversing the
    // direct forward of FIXED #12).
    assert_eq!(output.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("cannot compare"),
        "expected the cannot-compare refusal, got: {stdout}"
    );
    assert!(
        stdout.contains("file:../local-pkg"),
        "the refusal must name the target, got: {stdout}"
    );
    // The #11 half still holds: `package.json` must not be scanned for dependencies nobody
    // asked to install.
    assert!(
        !stdout.contains("Testing 1 package(s)"),
        "must not scan package.json when non-registry targets are passed, got: {stdout}"
    );

    // The refusal prints the command back, and a URL target carries whatever the operator typed
    // into it. It goes to stdout and so into CI logs, so the password and the token must not
    // survive the trip while the host and file name still identify the target.
    let output = pnpm_command(&[
        "pnpm",
        "add",
        "https://user:s3cr3t@evil.example/a/pkg.tgz?token=abc123",
    ])
    .current_dir(dir.path())
    .output()
    .expect("gyrseek process should run");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "{stdout}");
    assert!(
        !stdout.contains("s3cr3t") && !stdout.contains("abc123"),
        "credentials must not be printed: {stdout}"
    );
    assert!(
        stdout.contains("cannot compare") && stdout.contains("evil.example"),
        "the target must still be named: {stdout}"
    );
}

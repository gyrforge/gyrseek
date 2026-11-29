mod common;

use std::fs;
use std::path::Path;

fn run(dir: &Path, args: &[&str]) -> (Option<i32>, String) {
    let output = common::gyrseek()
        .args(args)
        .current_dir(dir)
        .env("GYRSEEK_TEST_BYPASS_RUNNER_INIT", "1")
        .env("GYRSEEK_TEST_FORCE_RELEASES_LAST_24H", "0")
        .output()
        .expect("gyrseek process should run");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).to_string(),
    )
}

fn project_with_lock() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("temp dir");
    fs::write(
        dir.path().join("package.json"),
        r#"{"dependencies":{"left-pad":"^1.3.0","is-odd":"~3.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},
            "node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"},
            "node_modules/is-odd":{"version":"3.0.1","resolved":"https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz"}}}"#,
    )
    .unwrap();
    dir
}

/// A lockfile's local entries are left out of the scan — they are the operator's own code, with no
/// published history to diff — but `npm ci` still installs them and their install scripts still
/// run, so a clear report covers less than the install does and has to say so (FIXED #522).
#[test]
fn local_lockfile_entries_are_named_as_not_compared() {
    let dir = tempfile::tempdir().expect("temp dir");
    fs::write(
        dir.path().join("package.json"),
        r#"{"dependencies":{"left-pad":"^1.3.0","my-local":"file:dep"}}"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},
            "node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"},
            "node_modules/my-local":{"resolved":"dep","link":true},
            "dep":{"name":"my-local","version":"1.0.0"}}}"#,
    )
    .unwrap();
    let (code, out) = run(dir.path(), &["npm", "install"]);
    assert_eq!(
        code,
        Some(1),
        "no Docker, so the scan itself fails closed: {out}"
    );
    assert!(
        out.contains("1 local lockfile entry is not compared: my-local"),
        "the skipped entry must be named: {out}"
    );
    assert!(
        out.contains("Testing 1 package(s)"),
        "only the registry package is scanned: {out}"
    );

    // Nothing to say when every entry is a published release: the notice must not become noise.
    let (_, out) = run(project_with_lock().path(), &["npm", "install"]);
    assert!(
        !out.contains("not compared"),
        "a registry-only lockfile must print no notice: {out}"
    );
}

/// A bundled dependency is installed but never resolved on its own, so `Testing N package(s)` is
/// not the whole tree. It is covered by the scan of the package that carries it, so the notice
/// explains the count rather than reporting a gap — and it must not appear when nothing is bundled.
#[test]
fn bundled_dependencies_are_explained_and_only_when_there_are_some() {
    let dir = tempfile::tempdir().expect("temp dir");
    fs::write(dir.path().join("package.json"), r#"{"dependencies":{}}"#).unwrap();
    fs::write(
        dir.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},
            "node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"},
            "node_modules/left-pad/node_modules/tiny-dep":{"version":"1.0.0","inBundle":true}}}"#,
    )
    .unwrap();
    let (_, out) = run(dir.path(), &["npm", "install"]);
    assert!(
        out.contains("1 bundled dependency is not scanned separately: tiny-dep (inside left-pad)"),
        "the carrier must be named: {out}"
    );
    assert!(
        out.contains("covered by the scan of the package that carries them"),
        "the notice must say why this is not a gap: {out}"
    );
    assert!(
        out.contains("Testing 1 package(s)"),
        "the bundled copy is not scanned on its own: {out}"
    );

    // Nothing bundled, nothing said.
    let (_, out) = run(project_with_lock().path(), &["npm", "install"]);
    assert!(!out.contains("bundled"), "{out}");

    // A package such as `npm` itself bundles dozens, so the list is capped and the rest counted.
    let dir = tempfile::tempdir().expect("temp dir");
    fs::write(dir.path().join("package.json"), r#"{"dependencies":{}}"#).unwrap();
    let bundled: String = (1..=7)
        .map(|i| format!(r#""node_modules/left-pad/node_modules/dep-{i}":{{"version":"1.0.0","inBundle":true}},"#))
        .collect();
    fs::write(
        dir.path().join("package-lock.json"),
        format!(
            r#"{{"lockfileVersion":3,"packages":{{"":{{"name":"app"}},{bundled}
            "node_modules/left-pad":{{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}}}}"#
        ),
    )
    .unwrap();
    let (_, out) = run(dir.path(), &["npm", "install"]);
    assert!(
        out.contains("7 bundled dependencies are not scanned separately"),
        "{out}"
    );
    assert!(
        out.contains("and 2 more"),
        "five are named and the rest counted: {out}"
    );
    assert!(
        !out.contains("dep-7 (inside left-pad)"),
        "the list is capped: {out}"
    );
}

/// Two shapes the single-entry case does not cover: the plural wording, and a lockfile that is
/// *only* local entries — a pure-workspace repository, where "no registry packages to scan" on its
/// own reads as an empty file rather than as a lockfile gyrseek cannot compare anything in.
#[test]
fn several_local_entries_are_named_in_the_plural_and_when_they_are_the_whole_lockfile() {
    let entries = |extra: &str| {
        format!(
            r#"{{"lockfileVersion":3,"packages":{{"":{{"name":"app"}},
            {extra}
            "node_modules/a-local":{{"resolved":"packages/a","link":true}},
            "node_modules/b-local":{{"resolved":"packages/b","link":true}},
            "packages/a":{{"name":"a-local","version":"1.0.0"}},
            "packages/b":{{"name":"b-local","version":"1.0.0"}}}}}}"#
        )
    };

    // Beside a registry package: the scan runs and the notice is plural.
    let dir = tempfile::tempdir().expect("temp dir");
    fs::write(dir.path().join("package.json"), r#"{"dependencies":{}}"#).unwrap();
    fs::write(
        dir.path().join("package-lock.json"),
        entries(r#""node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"},"#),
    )
    .unwrap();
    let (_, out) = run(dir.path(), &["npm", "install"]);
    assert!(
        out.contains("2 local lockfile entries are not compared: a-local, b-local"),
        "both entries must be named, in the plural: {out}"
    );
    // Before the report, not after it: a caveat that arrives after the verdict is read too late.
    let notice = out.find("not compared").expect("the notice");
    let report = out.find("Testing 1 package(s)").expect("the scan line");
    assert!(notice > report, "the notice belongs with the scan: {out}");

    // On their own: the command fails closed, and the message says what the lockfile did hold.
    let dir = tempfile::tempdir().expect("temp dir");
    fs::write(dir.path().join("package.json"), r#"{"dependencies":{}}"#).unwrap();
    fs::write(dir.path().join("package-lock.json"), entries("")).unwrap();
    let (code, out) = run(dir.path(), &["npm", "install"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("lists no registry packages to scan")
            && out.contains("2 local entries are your own code")
            && out.contains("a-local, b-local"),
        "the refusal must name what it could not compare: {out}"
    );
}

#[test]
fn npm_install_ci_and_i_scan_the_exact_versions_in_the_lockfile() {
    let dir = project_with_lock();
    for (args, label) in [
        (&["npm", "install"][..], "'install'"),
        (&["npm", "i"], "'i'"),
        (&["npm", "ci"], "'ci'"),
    ] {
        let (code, out) = run(dir.path(), args);
        assert_eq!(code, Some(1), "no Docker: the scan must fail closed");
        assert!(
            out.contains(&format!("{label} detected. Testing 2 package(s)")),
            "{args:?}: both locked packages must be scanned, got: {out}"
        );
    }
}

#[test]
fn without_a_lockfile_the_install_fails_closed_and_says_how_to_create_one() {
    let dir = tempfile::tempdir().expect("temp dir");
    fs::write(
        dir.path().join("package.json"),
        r#"{"dependencies":{"left-pad":"^1.3.0"}}"#,
    )
    .unwrap();
    for args in [&["npm", "install"][..], &["npm", "ci"]] {
        let (code, out) = run(dir.path(), args);
        assert_eq!(code, Some(1), "{args:?}");
        assert!(
            out.contains("No npm-shrinkwrap.json or package-lock.json"),
            "{args:?}: {out}"
        );
        assert!(
            out.contains("npm install --package-lock-only"),
            "{args:?}: {out}"
        );
        assert!(!out.contains("Testing"), "nothing may be scanned: {out}");
    }
    let (code, out) = run(dir.path(), &["pnpm", "install"]);
    assert_eq!(code, Some(1));
    assert!(out.contains("pnpm install --lockfile-only"), "{out}");
}

#[test]
fn with_both_npm_lockfiles_a_package_in_either_is_scanned_once() {
    let dir = project_with_lock(); // package-lock.json lists left-pad 1.3.0 and is-odd 3.0.1
    fs::write(
        dir.path().join("npm-shrinkwrap.json"),
        r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},
            "node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}"#,
    )
    .unwrap();
    let (_, out) = run(dir.path(), &["npm", "ci"]);
    assert!(
        out.contains("'ci' detected. Testing 2 package(s)"),
        "the shrinkwrap's left-pad is the same as the lockfile's, is-odd is only in the lockfile: {out}"
    );
}

#[test]
fn lockfile_only_flag_set_to_false_is_scanned_not_forwarded() {
    let dir = project_with_lock();
    for args in [
        &["npm", "install", "--package-lock-only", "false"][..],
        &["npm", "install", "--package-lock-only=false"],
        &["npm", "install", "--no-package-lock-only"],
    ] {
        let (code, out) = run(dir.path(), args);
        assert_eq!(code, Some(1), "{args:?}");
        assert!(out.contains("Testing 2 package(s)"), "{args:?}: {out}");
        assert!(!out.contains("Lockfile-only"), "{args:?}: {out}");
    }
}

#[test]
fn lockfile_only_commands_are_forwarded_with_ignore_scripts() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (_, out) = run(dir.path(), &["npm", "install", "--package-lock-only"]);
    assert!(out.contains("--ignore-scripts"), "{out}");
}

#[test]
fn update_without_packages_exits_1_with_the_lockfile_only_route() {
    let dir = project_with_lock();
    let (code, out) = run(dir.path(), &["npm", "update"]);
    assert_eq!(code, Some(1));
    assert!(out.contains("npm update --package-lock-only"), "{out}");
    assert!(!out.contains("Testing"), "{out}");
}

#[test]
fn ranges_on_the_command_line_are_scanned_at_the_latest_version() {
    let dir = project_with_lock();
    for args in [
        &["npm", "install", "lodash@^3.0.0"][..],
        &["npm", "install", "express", "lodash@>=4 <5"],
        &["pnpm", "add", "react@4.x"],
        &["npm", "update", "lodash@^3"],
    ] {
        let (code, out) = run(dir.path(), args);
        assert_eq!(
            code,
            Some(1),
            "no Docker: the scan itself fails closed, {args:?}"
        );
        assert!(
            out.contains("Testing"),
            "a range must reach the scan, {args:?}: {out}"
        );
        assert!(!out.contains("exact versions"), "{args:?}: {out}");
    }
}

#[test]
fn dist_tags_and_aliases_on_the_command_line_still_exit_1() {
    let dir = project_with_lock();
    for args in [
        &["pnpm", "add", "react@next"][..],
        &["npm", "install", "lodash@beta"],
        &["npm", "install", "foo@npm:bar@1.0.0"],
        &["npm", "install", "lodash@v"],
        &["pnpm", "add", "react@dev"],
    ] {
        let (code, out) = run(dir.path(), args);
        assert_eq!(code, Some(1), "{args:?}");
        assert!(
            out.contains("Failing closed") && out.contains("alias"),
            "{args:?}: {out}"
        );
        assert!(!out.contains("Testing"), "{args:?}: {out}");
    }
}

#[test]
fn lockfile_only_commands_are_forwarded_without_a_scan() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (_, out) = run(dir.path(), &["npm", "install", "--package-lock-only"]);
    assert!(out.contains("Lockfile-only command"), "{out}");
    assert!(!out.contains("Testing"), "{out}");
}

#[test]
fn empty_or_unparseable_lockfiles_fail_closed_instead_of_scanning_nothing() {
    for (name, content) in [
        ("package-lock.json", "{}"),
        (
            "package-lock.json",
            r#"{"lockfileVersion":3,"packages":{"":{"name":"app"}}}"#,
        ),
        ("package-lock.json", "this is not json"),
        ("package-lock.json", ""),
        ("npm-shrinkwrap.json", "[]"),
    ] {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join(name), content).unwrap();
        let (code, out) = run(dir.path(), &["npm", "ci"]);
        assert_eq!(code, Some(1), "{name}: {content:?}");
        assert!(
            out.contains("lists no registry packages"),
            "{name}: {content:?}: {out}"
        );
        assert!(!out.contains("Testing"), "{name}: {out}");
    }
    let dir = tempfile::tempdir().expect("temp dir");
    fs::write(
        dir.path().join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\n",
    )
    .unwrap();
    let (code, out) = run(dir.path(), &["pnpm", "install"]);
    assert_eq!(code, Some(1));
    assert!(out.contains("lists no registry packages"), "{out}");
}

fn run_with_stderr(dir: &Path, args: &[&str]) -> (Option<i32>, String) {
    let output = common::gyrseek()
        .args(args)
        .current_dir(dir)
        .env("GYRSEEK_TEST_BYPASS_RUNNER_INIT", "1")
        .env("GYRSEEK_TEST_FORCE_RELEASES_LAST_24H", "0")
        .output()
        .expect("gyrseek process should run");
    (
        output.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

const V1_LOCK_WITH_GIT: &str = r#"{"lockfileVersion":1,"dependencies":{
    "left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"},
    "is-odd":{"version":"3.0.1","resolved":"https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz","dependencies":{
        "is-number":{"version":"6.0.0","resolved":"https://registry.npmjs.org/is-number/-/is-number-6.0.0.tgz"}}},
    "from-git":{"version":"github:user/repo#abc"}}}"#;

#[test]
fn a_lockfile_entry_that_is_not_from_the_npm_registry_fails_closed() {
    let dir = tempfile::tempdir().expect("temp dir");
    fs::write(dir.path().join("package-lock.json"), V1_LOCK_WITH_GIT).unwrap();
    let (code, out) = run_with_stderr(dir.path(), &["npm", "ci"]);
    assert_eq!(code, Some(1));
    assert!(
        out.contains("from-git@github:user/repo#abc")
            && out.contains("internal_package_exemptions"),
        "{out}"
    );
    assert!(
        !out.contains("Testing"),
        "nothing is scanned when the lockfile is refused: {out}"
    );

    // A look-alike host is refused as well.
    fs::write(
        dir.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.0.0","resolved":"https://registry.npmjs.org@evil.example/x/-/x-1.0.0.tgz"}}}"#,
    )
    .unwrap();
    let (code, out) = run_with_stderr(dir.path(), &["npm", "install"]);
    assert_eq!(code, Some(1));
    assert!(
        out.contains("x@1.0.0") && out.contains("do not come from the npm registry"),
        "{out}"
    );
}

#[test]
fn an_exempt_package_lets_an_old_v1_lockfile_with_a_git_source_be_scanned() {
    let dir = tempfile::tempdir().expect("temp dir");
    fs::write(dir.path().join("package-lock.json"), V1_LOCK_WITH_GIT).unwrap();
    fs::write(
        dir.path().join("gyrseek.yaml"),
        "internal_package_exemptions:\n  - from-git\n",
    )
    .unwrap();
    let (code, out) = run(dir.path(), &["npm", "ci"]);
    assert_eq!(code, Some(1), "no Docker, so the scan itself fails closed");
    assert!(out.contains("Testing 4 package(s)"), "{out}");
}

#[test]
fn flags_around_exact_specs_do_not_change_what_is_scanned() {
    let dir = project_with_lock();
    for args in [
        &["npm", "install", "-D", "left-pad@1.3.0"][..],
        &["npm", "install", "left-pad@1.3.0", "--save-exact"],
        &["pnpm", "add", "-D", "left-pad@1.3.0", "-w"],
    ] {
        let (code, out) = run(dir.path(), args);
        assert_eq!(code, Some(1), "{args:?}");
        assert!(out.contains("Testing 1 package(s)"), "{args:?}: {out}");
    }
}

#[test]
fn pnpm_install_and_i_with_frozen_lockfile_flags_scan_the_lockfile() {
    let dir = tempfile::tempdir().expect("temp dir");
    fs::write(
        dir.path().join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\npackages:\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-a}\nsnapshots: {}\n",
    )
    .unwrap();
    for args in [
        &["pnpm", "install", "--frozen-lockfile"][..],
        &["pnpm", "i", "--prefer-offline"],
        &["pnpm", "install"],
    ] {
        let (code, out) = run(dir.path(), args);
        assert_eq!(code, Some(1), "{args:?}");
        assert!(out.contains("Testing 1 package(s)"), "{args:?}: {out}");
    }
}

#[test]
fn a_flag_that_turns_the_lockfile_off_is_refused_before_anything_is_scanned() {
    let dir = project_with_lock();
    for args in [
        &["npm", "install", "--no-package-lock"][..],
        &["npm", "ci", "--package-lock=false"],
    ] {
        let (code, out) = run_with_stderr(dir.path(), args);
        assert_eq!(code, Some(1), "{args:?}");
        assert!(out.contains("lockfile it scanned"), "{args:?}: {out}");
        assert!(
            !out.contains("Testing"),
            "{args:?}: refused before the scan: {out}"
        );
    }
    fs::write(
        dir.path().join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\npackages:\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-a}\nsnapshots: {}\n",
    )
    .unwrap();
    let (code, out) = run_with_stderr(dir.path(), &["pnpm", "install", "--no-frozen-lockfile"]);
    assert_eq!(code, Some(1));
    assert!(
        out.contains("lockfile it scanned") && !out.contains("Testing"),
        "{out}"
    );
}

/// npm 11 reads `npm-shrinkwrap.json` in preference to `package-lock.json`, npm 12 reads only
/// `package-lock.json`: with both present, both are scanned.
#[test]
fn both_npm_lockfiles_are_scanned_because_npm_versions_pick_different_ones() {
    let dir = tempfile::tempdir().expect("temp dir");
    let lock = |v: &str| {
        format!(
            r#"{{"lockfileVersion":3,"packages":{{"node_modules/left-pad":{{"version":"{v}","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-{v}.tgz"}}}}}}"#
        )
    };
    fs::write(dir.path().join("npm-shrinkwrap.json"), lock("1.3.0")).unwrap();
    fs::write(dir.path().join("package-lock.json"), lock("1.2.0")).unwrap();
    let (code, out) = run(dir.path(), &["npm", "ci"]);
    assert_eq!(code, Some(1), "no Docker, so the scan itself fails closed");
    assert!(out.contains("Testing 2 package(s)"), "{out}");
}

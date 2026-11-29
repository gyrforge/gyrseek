mod index_settings;
mod lock_verify;
mod parsing;
mod runtime_image;
mod sandbox;
mod scanning;

use std::collections::HashMap;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::net::IpAddr;
use std::process::Command;

use serde::{Deserialize, Deserializer};

use parsing::{
    RangeRequest, bundled_lockfile_entries, changed_inputs, check_ranges_against_scanned,
    freeze_lockfile_install, freeze_uv_sync, has_only_non_registry_npm_specs,
    is_lockfile_only_command, local_lockfile_entries, parse_npm_install_targets_with,
    parse_poetry_lock, parse_pylock, parse_python_install_targets,
    parse_requirements_packages_from_content, parse_uv_lock,
    parse_uv_lock_upgrade_packages_from_args, read_input, recorded_inputs,
    redact_credentialed_urls, redact_urls, rewrite_args_at,
};
use parsing::{parse_package_details, should_enforce_package_detection};
use runtime_image::{
    ImageChoice, normalize_node_config, normalize_python_config, select_for_manager,
};
use sandbox::{DEFAULT_PROBE_TIMEOUT_SECS, SandboxRunner, build_runner_from_env};
use scanning::{
    HARD_MINIMUM_AGE_HOURS, ImportAllowlists, PolicyConfig, ScanReport, normalize_git_clone_entry,
    scan_package_versions, scan_packages_versions,
};

const DEFAULT_CONFIG_PATH: &str = "gyrseek.yaml";

fn deserialize_new_package_exemptions<'de, D>(d: D) -> Result<HashMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NewPkgExemptions {
        Map(HashMap<String, String>),
        #[allow(dead_code)]
        InvalidMap(HashMap<String, serde_yaml::Value>),
        #[allow(dead_code)]
        List(Vec<String>),
        Null,
    }

    match NewPkgExemptions::deserialize(d)? {
        NewPkgExemptions::Map(m) => Ok(m),
        NewPkgExemptions::InvalidMap(_) => Err(serde::de::Error::custom(
            "Values in 'new_package_exemptions' must be strings (e.g. 'requests: \"1.0.0\"'). Found a non-string value.",
        )),
        NewPkgExemptions::List(v) if v.is_empty() => Ok(HashMap::new()),
        NewPkgExemptions::List(_) => Err(serde::de::Error::custom(
            "The 'new_package_exemptions' list format (e.g. '- pkg') is no longer supported. Use the map format: 'pkg: \"<version>\"'.",
        )),
        NewPkgExemptions::Null => Ok(HashMap::new()),
    }
}

/// One element of a mixed allowlist sequence: either a bare global entry or a
/// single-key map `{pkg_name: [entries]}` scoping the entries to one package.
#[derive(Deserialize)]
#[serde(untagged)]
enum AllowlistEntry {
    Global(String),
    PerPackage(HashMap<String, Vec<String>>),
}

#[derive(Deserialize, Default)]
struct GyrseekConfig {
    #[serde(default)]
    ip_allowlist: Vec<AllowlistEntry>,
    #[serde(default)]
    domain_allowlist: Vec<AllowlistEntry>,
    #[serde(default)]
    git_clone_allowlist: HashMap<String, Vec<String>>,
    #[serde(default)]
    baseline_overrides: HashMap<String, BaselineOverrideConfig>,
    #[serde(default)]
    baseline_count: Option<usize>,
    #[serde(default)]
    min_baseline_age_hours: HashMap<String, i64>,
    #[serde(default, deserialize_with = "deserialize_new_package_exemptions")]
    new_package_exemptions: HashMap<String, String>,
    #[serde(default)]
    internal_package_exemptions: Vec<String>,
    #[serde(default)]
    trusted_index_hosts: Vec<String>,
    #[serde(default)]
    release_burst_threshold: Option<usize>,
    #[serde(default)]
    release_burst_window_hours: Option<usize>,
    #[serde(default)]
    minimum_release_age_package: Option<usize>,
    #[serde(default)]
    probe_timeout_seconds: Option<usize>,
    #[serde(default)]
    trace_limit: Option<String>,
    #[serde(default)]
    python_version: Option<String>,
    #[serde(default)]
    node_version: Option<String>,
    #[serde(default)]
    process_exec_allowlist: HashMap<String, Vec<String>>,
    #[serde(default)]
    artifact_allowlist: HashMap<String, Vec<String>>,
    #[serde(default)]
    sensitive_file_access_allowlist: HashMap<String, Vec<String>>,
    #[serde(default)]
    import_scan: Option<bool>,
    #[serde(default)]
    allow_run: Option<bool>,
    #[serde(default)]
    import_timeout_seconds: Option<usize>,
    #[serde(default)]
    import_ip_allowlist: Vec<AllowlistEntry>,
    #[serde(default)]
    import_domain_allowlist: Vec<AllowlistEntry>,
    #[serde(default)]
    import_git_clone_allowlist: HashMap<String, Vec<String>>,
    #[serde(default)]
    import_process_exec_allowlist: HashMap<String, Vec<String>>,
    #[serde(default)]
    import_artifact_allowlist: HashMap<String, Vec<String>>,
    #[serde(default)]
    import_sensitive_file_access_allowlist: HashMap<String, Vec<String>>,
}

#[derive(Deserialize, Default)]
struct BaselineOverrideConfig {
    #[serde(default, rename = "baseline-1")]
    baseline_1: Option<String>,
    #[serde(default, rename = "baseline-2")]
    baseline_2: Option<String>,
}

/// Removes every `flag` from `args` and reports whether it was present, like
/// `--danger-disable-seccomp`: it is consumed wherever it appears and never forwarded.
///
/// The value of `--config`/`-c` is never taken for a flag, so a policy file that happens to be
/// called `--no-import-scan` still loads.
fn take_flag(args: Vec<String>, flag: &str) -> (Vec<String>, bool) {
    let mut found = false;
    let mut kept = Vec::with_capacity(args.len());
    let mut after_config = false;
    for arg in args {
        if arg == flag && !after_config {
            found = true;
        } else {
            after_config = arg == "--config" || arg == "-c";
            kept.push(arg);
        }
    }
    (kept, found)
}

fn take_no_sandbox_flag(args: Vec<String>) -> (Vec<String>, bool) {
    take_flag(args, "--no-sandbox")
}

/// Opt in to actually running the install after a clear scan. Without it gyrseek scans,
/// reports, and stops: a clear report is evidence, and acting on that evidence is the
/// operator's decision rather than a side effect of asking for one. Consumed wherever it
/// appears, like `--no-sandbox`, so it is never forwarded to the package manager.
fn take_allow_run_flag(args: Vec<String>) -> (Vec<String>, bool) {
    take_flag(args, "--allow-run")
}

fn parse_global_options(args: Vec<String>) -> Result<(Vec<String>, String, bool, bool), String> {
    if env::var("GYRSEEK_DOCKER_SECCOMP_PROFILE").is_ok() {
        eprintln!(
            "⚠️ [gyrseek] Warning: GYRSEEK_DOCKER_SECCOMP_PROFILE is deprecated and ignored. Use --danger-disable-seccomp instead."
        );
    }

    let mut cfg_path =
        env::var("GYRSEEK_CONFIG").unwrap_or_else(|_| DEFAULT_CONFIG_PATH.to_string());
    let mut cfg_explicit = env::var("GYRSEEK_CONFIG").is_ok();

    let danger_disable_seccomp = args.iter().any(|arg| arg == "--danger-disable-seccomp");
    let mut filtered_args = Vec::with_capacity(args.len());
    for arg in args {
        if arg != "--danger-disable-seccomp" {
            filtered_args.push(arg);
        }
    }
    let args = filtered_args;

    let mut idx = 0usize;

    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--config" || arg == "-c" {
            let Some(next) = args.get(idx + 1) else {
                return Err("Missing value for --config/-c".to_string());
            };
            cfg_path = next.clone();
            cfg_explicit = true;
            idx += 2;
            continue;
        }
        if let Some(path) = arg.strip_prefix("--config=") {
            if path.is_empty() {
                return Err("Missing value for --config option".to_string());
            }
            cfg_path = path.to_string();
            cfg_explicit = true;
            idx += 1;
            continue;
        }
        break;
    }

    Ok((
        args[idx..].to_vec(),
        cfg_path,
        cfg_explicit,
        danger_disable_seccomp,
    ))
}

fn parse_list(items: Vec<String>, lowercase: bool) -> HashSet<String> {
    items
        .into_iter()
        .map(|e| {
            if lowercase {
                e.trim().to_ascii_lowercase()
            } else {
                e.trim().to_string()
            }
        })
        .filter(|e| !e.is_empty())
        .collect()
}

/// Validates a per-package allowlist map key: trims whitespace, rejects blank
/// and reserved `"*"` keys (with warnings), and warns on whitespace-variant
/// collisions. Returns `Some(trimmed_key)` if valid, `None` to skip the entry.
fn validate_allowlist_pkg_key(
    pkg_raw: &str,
    allowlist_name: &str,
    existing: &HashMap<String, HashSet<String>>,
    has_global_variant: bool,
) -> Option<String> {
    let pkg = pkg_raw.trim().to_string();
    if pkg.is_empty() {
        println!("⚠️ [gyrseek] Ignoring {allowlist_name} entry with blank package name");
        return None;
    }
    if pkg == "*" {
        if has_global_variant {
            println!(
                "⚠️ [gyrseek] Ignoring {allowlist_name} per-package entry with reserved key \"*\"; use a bare global entry instead. Per-package entries are additive to global entries — global entries already apply to all packages."
            );
        } else {
            println!(
                "⚠️ [gyrseek] Ignoring {allowlist_name} entry with reserved key \"*\"; this allowlist does not support a global wildcard — use a specific package name"
            );
        }
        return None;
    }
    if pkg != pkg_raw && existing.contains_key(&pkg) {
        println!(
            "⚠️ [gyrseek] {allowlist_name} key {:?} trimmed to {:?} which already has entries; merging (check for duplicate/whitespace-variant keys)",
            pkg_raw, pkg
        );
    }
    Some(pkg)
}

/// Maps `Some(0)` → `None` with a warning, passes other `Some(v)` through,
/// and maps `None` → `None`. Used for optional config fields where 0 disables
/// the feature and should warn rather than silently no-op.
fn option_zero_to_none(val: Option<usize>, warn_msg: &str) -> Option<usize> {
    match val {
        Some(0) => {
            println!("⚠️ [gyrseek] {}", warn_msg);
            None
        }
        other => other,
    }
}

fn parse_list_map(
    map: HashMap<String, Vec<String>>,
    lowercase: bool,
    name: &str,
) -> HashMap<String, HashSet<String>> {
    let mut result: HashMap<String, HashSet<String>> = HashMap::new();
    for (package_raw, items) in map {
        let Some(package) = validate_allowlist_pkg_key(&package_raw, name, &result, false) else {
            continue;
        };
        let list = parse_list(items, lowercase);
        if list.is_empty() {
            println!(
                "⚠️ [gyrseek] {name} package key {:?} has no valid entries; no allowlist protection will be applied for this package",
                package
            );
        } else {
            result.entry(package).or_default().extend(list);
        }
    }
    result
}

/// Reads an `ip_allowlist`-style key: bare entries are global (under `"*"`), `{pkg: [..]}` entries
/// are per package. `name` is the key, for the messages.
fn parse_ip_allowlist(
    entries: Vec<AllowlistEntry>,
    name: &str,
) -> HashMap<String, HashSet<String>> {
    let mut ip_allowlist: HashMap<String, HashSet<String>> = HashMap::new();
    for entry in entries {
        match entry {
            AllowlistEntry::Global(s) => match s.parse::<IpAddr>() {
                Ok(_) => {
                    ip_allowlist
                        .entry("*".to_string())
                        .or_default()
                        .insert(scanning::normalize_ip_string(&s));
                }
                Err(_) => {
                    println!(
                        "⚠️ [gyrseek] Ignoring invalid {name} entry (not an IP): {}",
                        s
                    );
                }
            },
            AllowlistEntry::PerPackage(map) => {
                for (pkg_raw, ips) in map {
                    let Some(pkg) = validate_allowlist_pkg_key(&pkg_raw, name, &ip_allowlist, true)
                    else {
                        continue;
                    };
                    let set = ip_allowlist.entry(pkg.clone()).or_default();
                    for s in ips {
                        match s.parse::<IpAddr>() {
                            Ok(_) => {
                                set.insert(scanning::normalize_ip_string(&s));
                            }
                            Err(_) => {
                                println!(
                                    "⚠️ [gyrseek] Ignoring invalid {name} entry '{}' for package '{}'",
                                    s, pkg
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    ip_allowlist
}

/// The same for a `domain_allowlist`-style key.
fn parse_domain_allowlist(
    entries: Vec<AllowlistEntry>,
    name: &str,
) -> HashMap<String, HashSet<String>> {
    let mut domain_allowlist: HashMap<String, HashSet<String>> = HashMap::new();
    for entry in entries {
        match entry {
            AllowlistEntry::Global(s) => {
                let normalized = s.trim().trim_end_matches('.').to_ascii_lowercase();
                if normalized == "*" {
                    println!(
                        "⚠️ [gyrseek] Ignoring overly permissive {name} entry: \"*\" does not match any domain. Use exact domain names (e.g. 'pypi.org') or remove this entry."
                    );
                } else if normalized.is_empty() {
                    println!("⚠️ [gyrseek] Ignoring blank {name} entry");
                } else if !normalized.contains('.') {
                    println!(
                        "⚠️ [gyrseek] Ignoring {name} entry {:?}: a bare label without a dot would match all subdomains of any TLD. Use a fully-qualified domain (e.g. 'pypi.org').",
                        s.trim()
                    );
                } else {
                    domain_allowlist
                        .entry("*".to_string())
                        .or_default()
                        .insert(normalized);
                }
            }
            AllowlistEntry::PerPackage(map) => {
                for (pkg_raw, domains) in map {
                    let Some(pkg) =
                        validate_allowlist_pkg_key(&pkg_raw, name, &domain_allowlist, true)
                    else {
                        continue;
                    };
                    let set = domain_allowlist.entry(pkg.clone()).or_default();
                    for s in domains {
                        let normalized = s.trim().trim_end_matches('.').to_ascii_lowercase();
                        if normalized == "*" {
                            println!(
                                "⚠️ [gyrseek] Ignoring overly permissive {name} entry \"*\" for package '{}': does not match any domain. Use exact domain names (e.g. 'pypi.org') or remove this entry.",
                                pkg
                            );
                        } else if normalized.is_empty() {
                            println!(
                                "⚠️ [gyrseek] Ignoring blank {name} entry for package '{}'",
                                pkg
                            );
                        } else if !normalized.contains('.') {
                            println!(
                                "⚠️ [gyrseek] Ignoring {name} entry {:?} for package '{}': a bare label without a dot would match all subdomains of any TLD. Use a fully-qualified domain (e.g. 'pypi.org').",
                                s.trim(),
                                pkg
                            );
                        } else {
                            set.insert(normalized);
                        }
                    }
                }
            }
        }
    }
    domain_allowlist
}

/// A `sensitive_file_access_allowlist`-style key: a broad entry (`*`, `/`) would allow every
/// file, so it is dropped, and so is a package left with nothing.
fn parse_sensitive_file_allowlist(
    map: HashMap<String, Vec<String>>,
    name: &str,
) -> HashMap<String, HashSet<String>> {
    let mut allowlist = parse_list_map(map, false, name);
    for (pkg, entries) in allowlist.iter_mut() {
        entries.retain(|v| {
            let t = v.trim();
            if t == "*" || t == "/" || t == "*/" || t == "/*" {
                println!(
                    "⚠️ [gyrseek] Ignoring overly permissive {name} entry '{}' for package '{}'",
                    v, pkg
                );
                false
            } else {
                true
            }
        });
    }
    allowlist.retain(|pkg, entries| {
        if entries.is_empty() {
            println!(
                "⚠️ [gyrseek] {name} package '{}' has no valid entries after filtering; no allowlist protection will be applied",
                pkg
            );
            false
        } else {
            true
        }
    });
    allowlist
}

/// A `git_clone_allowlist`-style key. Only the repository part is lowercased: option values such
/// as paths keep their case.
fn parse_git_clone_allowlist(
    map: HashMap<String, Vec<String>>,
    name: &str,
) -> HashMap<String, HashSet<String>> {
    parse_list_map(map, false, name)
        .into_iter()
        .map(|(pkg, entries)| {
            let entries = entries
                .iter()
                .map(|e| normalize_git_clone_entry(e))
                .collect();
            (pkg, entries)
        })
        .collect()
}

fn load_policy_config(path: &str, explicit: bool) -> Result<PolicyConfig, String> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if !explicit && e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PolicyConfig::default());
        }
        Err(e) => {
            return Err(format!("Failed to read config file '{}': {}", path, e));
        }
    };

    let cfg: GyrseekConfig = serde_yaml::from_str(&content)
        .map_err(|e| format!("Failed to parse YAML config '{}': {}", path, e))?;

    let ip_allowlist = parse_ip_allowlist(cfg.ip_allowlist, "ip_allowlist");
    let domain_allowlist = parse_domain_allowlist(cfg.domain_allowlist, "domain_allowlist");

    let mut baseline_overrides = HashMap::new();
    for (package, cfg) in cfg.baseline_overrides {
        let package = package.trim().to_string();
        if package.is_empty() {
            continue;
        }

        let baseline_1 = cfg
            .baseline_1
            .as_ref()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let baseline_2 = cfg
            .baseline_2
            .as_ref()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        if baseline_1.is_some() || baseline_2.is_some() {
            baseline_overrides.insert(package, (baseline_1, baseline_2));
        }
    }

    let baseline_count = match cfg.baseline_count {
        Some(0) => {
            println!("⚠️ [gyrseek] Ignoring invalid baseline_count=0; using default 2");
            2
        }
        Some(v) => v,
        None => 2,
    };

    let mut min_baseline_age_hours = HashMap::new();
    for (package, mut hours) in cfg.min_baseline_age_hours {
        let package = package.trim().to_string();
        if package.is_empty() {
            continue;
        }
        if hours < HARD_MINIMUM_AGE_HOURS {
            println!(
                "⚠️ [gyrseek] Warning: min_baseline_age_hours for '{}' is set to {} hours, which is below the hardcoded security floor. Automatically raising it to {} hours.",
                package, hours, HARD_MINIMUM_AGE_HOURS
            );
            hours = HARD_MINIMUM_AGE_HOURS;
        }
        min_baseline_age_hours.insert(package, hours);
    }

    let new_package_exemptions: HashMap<String, String> = cfg
        .new_package_exemptions
        .into_iter()
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .filter(|(k, v)| {
            if k.is_empty() {
                return false;
            }
            if v.is_empty() {
                println!(
                    "⚠️ [gyrseek] Warning: new_package_exemption for '{}' has an empty version. \
                     This exemption will never match and has been removed. \
                     Specify a version: '{}: \"<version>\"' in your configuration.",
                    k, k
                );
                return false;
            }
            true
        })
        .collect();
    let internal_package_exemptions = parse_list(cfg.internal_package_exemptions, false);
    let trusted_index_hosts: HashSet<String> = cfg
        .trusted_index_hosts
        .iter()
        .map(|h| index_settings::normalize_trusted_host(h))
        .filter(|h| {
            let valid = !h.is_empty() && !h.contains(['*', ' ', '/']);
            if !valid {
                println!(
                    "⚠️ [gyrseek] Ignoring trusted_index_hosts entry '{h}': it must be one host name such as nexus.corp.example (no wildcards; hosts are matched exactly)."
                );
            }
            valid
        })
        .collect();

    let release_burst_threshold = option_zero_to_none(
        cfg.release_burst_threshold,
        "Ignoring invalid release_burst_threshold=0; disabling burst checker",
    );

    let release_burst_window_hours = option_zero_to_none(
        cfg.release_burst_window_hours,
        "Ignoring invalid release_burst_window_hours=0; using default 24",
    )
    .unwrap_or(24);

    // A trace limit that is not a size is dropped here, not later: the default applies.
    let trace_limit = cfg
        .trace_limit
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .filter(|v| {
            let valid = sandbox::is_valid_size(v);
            if !valid {
                println!(
                    "⚠️ [gyrseek] Ignoring trace_limit '{v}': it must be a size such as 256m, 1g or 65536k. Using the default."
                );
            }
            valid
        });

    let minimum_release_age_package = option_zero_to_none(
        cfg.minimum_release_age_package,
        "Ignoring invalid minimum_release_age_package=0; disabling minimum release age check",
    );

    let probe_timeout_seconds = option_zero_to_none(
        cfg.probe_timeout_seconds,
        "Ignoring invalid probe_timeout_seconds=0; using default 300",
    )
    .unwrap_or(DEFAULT_PROBE_TIMEOUT_SECS);

    // A value that is not a supported version is a hard error: silently scanning on a
    // different runtime than the one asked for would be misleading.
    let runtime_version =
        |key: &str,
         image_var: &str,
         raw: Option<String>,
         normalize: fn(&str) -> Result<String, String>| {
            raw.map(|raw| {
            normalize(&raw).map_err(|e| {
                format!(
                    "{key} in '{path}': {e}. Point {image_var} at your own image to use another version."
                )
            })
        })
        .transpose()
        };
    let python_version = runtime_version(
        "python_version",
        "GYRSEEK_PY_SCANNER_IMAGE",
        cfg.python_version,
        normalize_python_config,
    )?;
    let node_version = runtime_version(
        "node_version",
        "GYRSEEK_NPM_SCANNER_IMAGE",
        cfg.node_version,
        normalize_node_config,
    )?;

    let process_exec_allowlist =
        parse_list_map(cfg.process_exec_allowlist, true, "process_exec_allowlist");
    let artifact_allowlist = parse_list_map(cfg.artifact_allowlist, false, "artifact_allowlist");
    let sensitive_file_access_allowlist = parse_sensitive_file_allowlist(
        cfg.sensitive_file_access_allowlist,
        "sensitive_file_access_allowlist",
    );
    let git_clone_allowlist =
        parse_git_clone_allowlist(cfg.git_clone_allowlist, "git_clone_allowlist");
    let import_timeout_seconds = option_zero_to_none(
        cfg.import_timeout_seconds,
        "Ignoring invalid import_timeout_seconds=0; using default 300",
    )
    .unwrap_or(DEFAULT_PROBE_TIMEOUT_SECS);
    let import_allowlists = ImportAllowlists {
        ip: parse_ip_allowlist(cfg.import_ip_allowlist, "import_ip_allowlist"),
        domain: parse_domain_allowlist(cfg.import_domain_allowlist, "import_domain_allowlist"),
        git_clone: parse_git_clone_allowlist(
            cfg.import_git_clone_allowlist,
            "import_git_clone_allowlist",
        ),
        process_exec: parse_list_map(
            cfg.import_process_exec_allowlist,
            true,
            "import_process_exec_allowlist",
        ),
        artifact: parse_list_map(
            cfg.import_artifact_allowlist,
            false,
            "import_artifact_allowlist",
        ),
        sensitive_file: parse_sensitive_file_allowlist(
            cfg.import_sensitive_file_access_allowlist,
            "import_sensitive_file_access_allowlist",
        ),
    };

    Ok(PolicyConfig {
        ip_allowlist,
        domain_allowlist,
        git_clone_allowlist,
        baseline_overrides,
        baseline_count,
        min_baseline_age_hours_by_package: min_baseline_age_hours,
        new_package_exemptions,
        internal_package_exemptions,
        trusted_index_hosts,
        release_burst_threshold,
        release_burst_window_hours,
        minimum_release_age_package,
        probe_timeout_seconds,
        trace_limit,
        python_version,
        node_version,
        process_exec_allowlist,
        artifact_allowlist,
        sensitive_file_access_allowlist,
        import_scan: cfg.import_scan.unwrap_or(true),
        allow_run: cfg.allow_run.unwrap_or(false),
        import_timeout_seconds,
        import_allowlists,
    })
}

#[cfg(test)]
mod config_tests {
    use super::{load_policy_config, parse_global_options, take_no_sandbox_flag};
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn parses_global_config_flag_and_strips_it_from_manager_args() {
        let args = vec![
            "--config".to_string(),
            "my-policy.yaml".to_string(),
            "npm".to_string(),
            "install".to_string(),
            "lodash".to_string(),
        ];

        let (manager_args, cfg_path, cfg_explicit, _) =
            parse_global_options(args).expect("parse should succeed");
        assert_eq!(manager_args, vec!["npm", "install", "lodash"]);
        assert_eq!(cfg_path, "my-policy.yaml");
        assert!(cfg_explicit);
    }

    #[test]
    fn keeps_args_untouched_when_no_global_options_present() {
        let args = vec!["uv".to_string(), "sync".to_string()];
        let (manager_args, _, _, _) = parse_global_options(args).expect("parse should succeed");
        assert_eq!(manager_args, vec!["uv", "sync"]);
    }

    fn load(file: &NamedTempFile) -> super::PolicyConfig {
        load_policy_config(file.path().to_str().expect("path should be utf8"), true)
            .expect("config should parse")
    }

    #[test]
    fn missing_default_config_returns_empty_allowlist() {
        let missing = "gyrseek-config-does-not-exist.yaml";
        let cfg = load_policy_config(missing, false).expect("missing default should be allowed");
        assert!(cfg.ip_allowlist.is_empty());
        assert!(cfg.domain_allowlist.is_empty());
        assert!(cfg.baseline_overrides.is_empty());
        assert_eq!(cfg.baseline_count, 2);
        assert!(cfg.min_baseline_age_hours_by_package.is_empty());
        assert!(cfg.new_package_exemptions.is_empty());
        assert!(cfg.release_burst_threshold.is_none());
        assert_eq!(cfg.release_burst_window_hours, 24);
        assert!(cfg.minimum_release_age_package.is_none());
        assert!(cfg.git_clone_allowlist.is_empty());
    }

    #[test]
    fn missing_explicit_config_fails_closed() {
        let missing = "gyrseek-config-does-not-exist.yaml";
        let err =
            load_policy_config(missing, true).expect_err("explicit config missing should fail");
        assert!(err.contains("Failed to read config file"));
    }

    #[test]
    fn parses_allowlists_and_baseline_overrides() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(
            file,
            "ip_allowlist:\n  - 1.1.1.1\n  - invalid-entry\n  - 8.8.8.8\n  - 2001:0db8:0000:0000:0000:ff00:0042:8329\ndomain_allowlist:\n  -  Example.COM.  \n  - sub.safe.net\nbaseline_overrides:\n  requests:\n    baseline-1: \"2.30.0\"\n    baseline-2: \"2.29.0\"\n  lodash:\n    baseline-1: \"4.17.20\""
        )
        .expect("config should be written");

        let cfg = load(&file);

        let global_ips = cfg
            .ip_allowlist
            .get("*")
            .expect("global ip_allowlist entry");
        assert_eq!(global_ips.len(), 3);
        assert!(global_ips.contains("1.1.1.1"));
        assert!(global_ips.contains("8.8.8.8"));
        assert!(global_ips.contains("2001:db8::ff00:42:8329"));
        let global_domains = cfg
            .domain_allowlist
            .get("*")
            .expect("global domain_allowlist entry");
        assert!(global_domains.contains("example.com"));
        assert!(global_domains.contains("sub.safe.net"));
        assert_eq!(cfg.baseline_overrides.len(), 2);
        assert_eq!(
            cfg.baseline_overrides.get("requests"),
            Some(&(Some("2.30.0".to_string()), Some("2.29.0".to_string())))
        );
        assert_eq!(
            cfg.baseline_overrides.get("lodash"),
            Some(&(Some("4.17.20".to_string()), None))
        );
        assert_eq!(cfg.baseline_count, 2);
        assert!(cfg.min_baseline_age_hours_by_package.is_empty());
        assert!(cfg.new_package_exemptions.is_empty());
        assert!(cfg.release_burst_threshold.is_none());
        assert_eq!(cfg.release_burst_window_hours, 24);
        assert!(cfg.minimum_release_age_package.is_none());
        assert!(cfg.git_clone_allowlist.is_empty());
    }

    #[test]
    fn parses_per_package_ip_and_domain_allowlist() {
        let yaml = "ip_allowlist:\n  - 1.1.1.1\n  - requests:\n    - 5.6.7.8\n  - boto3:\n    - 9.10.11.12\ndomain_allowlist:\n  - global.example.com\n  - requests:\n    - api.requests-cdn.net\n";
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "{}", yaml).expect("config should be written");
        let cfg = load(&file);

        let global_ips = cfg.ip_allowlist.get("*").expect("global ips");
        assert_eq!(global_ips.len(), 1);
        assert!(global_ips.contains("1.1.1.1"));

        let requests_ips = cfg.ip_allowlist.get("requests").expect("requests ips");
        assert!(requests_ips.contains("5.6.7.8"));

        let boto3_ips = cfg.ip_allowlist.get("boto3").expect("boto3 ips");
        assert!(boto3_ips.contains("9.10.11.12"));

        // requests per-package IP must not appear in global or boto3 entries
        assert!(!global_ips.contains("5.6.7.8"));
        assert!(!boto3_ips.contains("5.6.7.8"));

        let global_domains = cfg.domain_allowlist.get("*").expect("global domains");
        assert!(global_domains.contains("global.example.com"));

        let requests_domains = cfg
            .domain_allowlist
            .get("requests")
            .expect("requests domains");
        assert!(requests_domains.contains("api.requests-cdn.net"));
        assert!(!global_domains.contains("api.requests-cdn.net"));
    }

    #[test]
    fn ip_allowlist_config_load_normalizes_ipv4_mapped_ipv6() {
        // Fix #305 collapses ::ffff:x.x.x.x → bare IPv4 at config-load time.
        // This test exercises the glue between load_policy_config and
        // normalize_ip_string — a regression would store raw ::ffff: forms,
        // causing bare-IPv4 connection IPs to miss the allowlist.
        let yaml = concat!(
            "ip_allowlist:\n",
            "  - \"::ffff:203.0.113.5\"\n", // global IPv4-mapped
            "  - requests:\n",
            "    - \"::ffff:198.51.100.1\"\n", // per-package IPv4-mapped
        );
        let mut file = NamedTempFile::new().expect("temp file");
        writeln!(file, "{}", yaml).expect("write");
        let cfg = load(&file);

        let global = cfg.ip_allowlist.get("*").expect("global bucket");
        assert!(
            global.contains("203.0.113.5"),
            "global ::ffff:203.0.113.5 must be stored as bare IPv4"
        );
        assert!(
            !global.contains("::ffff:203.0.113.5"),
            "raw IPv4-mapped form must not be stored"
        );

        let pkg = cfg.ip_allowlist.get("requests").expect("requests bucket");
        assert!(
            pkg.contains("198.51.100.1"),
            "per-package ::ffff:198.51.100.1 must be stored as bare IPv4"
        );
        assert!(
            !pkg.contains("::ffff:198.51.100.1"),
            "raw IPv4-mapped form must not be stored in per-package bucket"
        );
    }

    #[test]
    fn per_package_allowlist_key_trimmed_and_blank_key_dropped() {
        // Key with surrounding whitespace must be stored under the trimmed name.
        // A key that trims to "" must be silently dropped (not stored under "").
        let yaml = concat!(
            "ip_allowlist:\n",
            "  - \"  requests  \":\n",
            "    - 5.6.7.8\n",
            "  - \"   \":\n", // blank after trim — should be dropped
            "    - 9.9.9.9\n",
            "domain_allowlist:\n",
            "  - \"  boto3  \":\n",
            "    - api.boto3-cdn.net\n",
            "  - \"  \":\n", // blank after trim — should be dropped
            "    - bad.example.com\n",
        );
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "{}", yaml).expect("config should be written");
        let cfg = load(&file);

        // Trimmed key present, untrimmed absent — regression guard for #302
        let req_ips = cfg.ip_allowlist.get("requests").expect("requests ips");
        assert!(req_ips.contains("5.6.7.8"));
        assert!(!cfg.ip_allowlist.contains_key("  requests  "));

        // Blank key dropped entirely
        assert!(!cfg.ip_allowlist.contains_key(""));
        assert!(!cfg.ip_allowlist.contains_key("   "));

        let boto3_domains = cfg.domain_allowlist.get("boto3").expect("boto3 domains");
        assert!(boto3_domains.contains("api.boto3-cdn.net"));
        assert!(!cfg.domain_allowlist.contains_key("  boto3  "));
        assert!(!cfg.domain_allowlist.contains_key(""));
        assert!(!cfg.domain_allowlist.contains_key("  "));
    }

    #[test]
    fn per_package_allowlist_star_key_rejected_for_ip_domain_and_list_map() {
        // "*" as a per-package key must be dropped with a warning, not silently
        // merged into the global "*" bucket or stored as a per-package entry.
        let yaml = concat!(
            "ip_allowlist:\n",
            "  - \"*\":\n",
            "    - 9.9.9.9\n",
            "domain_allowlist:\n",
            "  - \"*\":\n",
            "    - cdn.example.com\n",
            "git_clone_allowlist:\n",
            "  \"*\":\n",
            "    - https://github.com/evil/repo.git\n",
        );
        let mut file = NamedTempFile::new().expect("temp file");
        writeln!(file, "{}", yaml).expect("write");
        let cfg = load(&file);

        // ip_allowlist: global "*" bucket must be empty — the per-package "*" was rejected
        assert!(
            cfg.ip_allowlist.get("*").is_none_or(|s| s.is_empty()),
            "ip_allowlist \"*\" bucket must be empty when only per-package \"*\" key was used"
        );
        // domain_allowlist: same
        assert!(
            cfg.domain_allowlist.get("*").is_none_or(|s| s.is_empty()),
            "domain_allowlist \"*\" bucket must be empty when only per-package \"*\" key was used"
        );
        // git_clone_allowlist: "*" key must be dropped, not stored
        assert!(
            !cfg.git_clone_allowlist.contains_key("*"),
            "git_clone_allowlist must not store \"*\" as a package key"
        );
    }

    #[test]
    fn domain_allowlist_star_value_rejected_in_global_and_per_package_positions() {
        // "*" as a domain VALUE (not key) must be dropped with a warning in both
        // the global list and the per-package list positions. It passes serde
        // parsing but domain_is_allowlisted never matches it (neither exact nor
        // ends_with(".*")), so silently keeping it would create a dead entry with
        // no diagnostic — FIXED #315.
        let yaml = concat!(
            "domain_allowlist:\n",
            "  - \"*\"\n", // global position
            "  - requests:\n",
            "    - \"*\"\n",           // per-package position
            "    - cdn.example.com\n", // legitimate entry must survive
        );
        let mut file = NamedTempFile::new().expect("temp file");
        writeln!(file, "{}", yaml).expect("write");
        let cfg = load(&file);

        // Global "*" bucket must not contain the literal "*"
        let star_not_in_global = cfg
            .domain_allowlist
            .get("*")
            .is_none_or(|s| !s.contains("*"));
        assert!(
            star_not_in_global,
            "global domain_allowlist must not store \"*\" as a domain value"
        );
        // Per-package "requests" entry must not contain "*", but must keep cdn.example.com
        let pkg_domains = cfg
            .domain_allowlist
            .get("requests")
            .expect("requests domain entry must exist");
        assert!(
            !pkg_domains.contains("*"),
            "per-package domain_allowlist must not store \"*\" as a domain value"
        );
        assert!(
            pkg_domains.contains("cdn.example.com"),
            "legitimate per-package domain entry must be kept"
        );
    }

    #[test]
    fn domain_allowlist_empty_value_dropped_in_global_and_per_package_positions() {
        // An empty string or whitespace-only value normalizes to "" and must be
        // silently dropped (with a warning) in both global and per-package positions.
        // FIXED #328.
        let yaml = concat!(
            "domain_allowlist:\n",
            "  - \"\"\n",   // global empty
            "  - \"  \"\n", // global whitespace-only
            "  - requests:\n",
            "    - \"\"\n",            // per-package empty
            "    - cdn.example.com\n", // legitimate entry must survive
        );
        let mut file = NamedTempFile::new().expect("temp file");
        writeln!(file, "{}", yaml).expect("write");
        let cfg = load(&file);

        // Global "*" bucket must not contain empty string
        assert!(
            cfg.domain_allowlist
                .get("*")
                .is_none_or(|s| !s.contains("")),
            "global domain_allowlist must not store empty string as a domain value"
        );
        // Per-package "requests" must not have empty entry but must keep cdn.example.com
        let pkg_domains = cfg
            .domain_allowlist
            .get("requests")
            .expect("requests domain entry must exist");
        assert!(
            !pkg_domains.contains(""),
            "per-package domain_allowlist must not store empty string as a domain value"
        );
        assert!(
            pkg_domains.contains("cdn.example.com"),
            "legitimate per-package domain entry must be kept"
        );
    }

    #[test]
    fn per_package_allowlist_whitespace_collision_merges_both_ip_sets() {
        // Two YAML keys that differ only by surrounding whitespace both trim to
        // the same package name — their IP sets must be merged, not silently
        // dropped. This is the allowlist analogue of OPEN #277.
        let yaml = concat!(
            "ip_allowlist:\n",
            "  - requests:\n",
            "    - 1.2.3.4\n",
            "  - \"  requests  \":\n",
            "    - 5.6.7.8\n",
        );
        let mut file = NamedTempFile::new().expect("temp file");
        writeln!(file, "{}", yaml).expect("write");
        let cfg = load(&file);

        let ips = cfg
            .ip_allowlist
            .get("requests")
            .expect("requests must be present");
        assert!(ips.contains("1.2.3.4"), "first key's IP must be present");
        assert!(
            ips.contains("5.6.7.8"),
            "whitespace-variant key's IP must be merged in"
        );
    }

    #[test]
    fn domain_allowlist_bare_tld_rejected_in_global_and_per_package_positions() {
        // A domain entry with no dot (e.g. "com") would match evil.com, attacker.com, etc.
        // via ends_with(".com"). It must be rejected at config-load time (FIXED #367).
        let yaml = concat!(
            "domain_allowlist:\n",
            "  - com\n",      // global bare TLD — must be dropped
            "  - pypi.org\n", // global valid — must be kept
            "  - requests:\n",
            "    - org\n",                    // per-package bare TLD — must be dropped
            "    - files.pythonhosted.org\n", // per-package valid — must be kept
        );
        let mut file = NamedTempFile::new().expect("temp file");
        writeln!(file, "{}", yaml).expect("write");
        let cfg = load(&file);

        let global = cfg.domain_allowlist.get("*").expect("global bucket");
        assert!(!global.contains("com"), "bare TLD 'com' must be rejected");
        assert!(
            global.contains("pypi.org"),
            "valid global entry must be kept"
        );

        let pkg = cfg
            .domain_allowlist
            .get("requests")
            .expect("requests bucket");
        assert!(
            !pkg.contains("org"),
            "bare TLD 'org' must be rejected for per-package"
        );
        assert!(
            pkg.contains("files.pythonhosted.org"),
            "valid per-package entry must be kept"
        );
    }

    #[test]
    fn sensitive_file_access_allowlist_all_values_filtered_drops_key() {
        // When all values for a package in sensitive_file_access_allowlist are
        // overly-permissive ("*", "/", "*/", "/*"), the package key must be removed
        // from the map entirely — not left as an empty HashSet (FIXED #368).
        let yaml = concat!(
            "sensitive_file_access_allowlist:\n",
            "  all-bad-pkg:\n",
            "    - \"*\"\n",
            "    - /\n",
            // All four guards, not just the two: a regression dropping the `*/` or `/*` case
            // used to pass here because only `*` and `/` were exercised (FIXED #382).
            "    - \"*/\"\n",
            "    - \"/*\"\n",
            "  mixed-pkg:\n",
            "    - \"*\"\n",
            "    - \"*/\"\n",
            "    - \"/*\"\n",
            "    - .env\n", // one valid entry survives
        );
        let mut file = NamedTempFile::new().expect("temp file");
        writeln!(file, "{}", yaml).expect("write");
        let cfg = load(&file);

        assert!(
            !cfg.sensitive_file_access_allowlist
                .contains_key("all-bad-pkg"),
            "key with only overly-permissive values must be removed entirely"
        );
        let mixed = cfg
            .sensitive_file_access_allowlist
            .get("mixed-pkg")
            .expect("mixed-pkg must be present");
        assert!(mixed.contains(".env"), "valid entry must survive");
        for bad in ["*", "/", "*/", "/*"] {
            assert!(
                !mixed.contains(bad),
                "overly-permissive entry {bad:?} must be removed"
            );
        }
    }

    #[test]
    fn parse_list_map_whitespace_collision_merges_both_value_sets() {
        // Two YAML keys differing only in surrounding whitespace must merge their
        // value sets, not silently drop one. Covers the parse_list_map path (here
        // via git_clone_allowlist) which shares the same validate_allowlist_pkg_key
        // → entry().or_default().extend() merge semantics as ip/domain PerPackage.
        let yaml = concat!(
            "git_clone_allowlist:\n",
            "  requests:\n",
            "    - https://github.com/psf/requests.git\n",
            "  \"  requests  \":\n",
            "    - https://github.com/psf/requests-cache.git\n",
        );
        let mut file = NamedTempFile::new().expect("temp file");
        writeln!(file, "{}", yaml).expect("write");
        let cfg = load(&file);

        let urls = cfg
            .git_clone_allowlist
            .get("requests")
            .expect("requests must be present");
        assert!(
            urls.contains("https://github.com/psf/requests.git"),
            "first key's URL must be present"
        );
        assert!(
            urls.contains("https://github.com/psf/requests-cache.git"),
            "whitespace-variant key's URL must be merged in"
        );
    }

    #[test]
    fn parses_baseline_count_override_from_config() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "baseline_count: 4").expect("config should be written");
        assert_eq!(load(&file).baseline_count, 4);
    }

    #[test]
    fn parses_per_package_min_baseline_age_hours() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(
            file,
            "min_baseline_age_hours:\n  requests: 36\n  lodash: 48\n  badpkg: 0"
        )
        .expect("config should be written");

        let cfg = load(&file);
        assert_eq!(
            cfg.min_baseline_age_hours_by_package.get("requests"),
            Some(&36)
        );
        assert_eq!(
            cfg.min_baseline_age_hours_by_package.get("lodash"),
            Some(&48)
        );
        assert_eq!(
            cfg.min_baseline_age_hours_by_package.get("badpkg"),
            Some(&24)
        );
    }

    #[test]
    fn clamps_min_baseline_age_hours_to_hard_floor() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(
            file,
            "min_baseline_age_hours:\n  pkg_zero: 0\n  pkg_below: 23\n  pkg_exact: 24\n  pkg_above: 25\n  pkg_high: 999\n  \"  pkg_whitespace  \": 10"
        )
        .expect("config should be written");

        let cfg = load(&file);

        // 0 -> clamped to 24
        assert_eq!(
            cfg.min_baseline_age_hours_by_package.get("pkg_zero"),
            Some(&24)
        );

        // 23 -> clamped to 24
        assert_eq!(
            cfg.min_baseline_age_hours_by_package.get("pkg_below"),
            Some(&24)
        );

        // 24 -> exactly the floor, remains 24
        assert_eq!(
            cfg.min_baseline_age_hours_by_package.get("pkg_exact"),
            Some(&24)
        );

        // 25 -> above floor, remains 25
        assert_eq!(
            cfg.min_baseline_age_hours_by_package.get("pkg_above"),
            Some(&25)
        );

        // 999 -> above floor, remains 999
        assert_eq!(
            cfg.min_baseline_age_hours_by_package.get("pkg_high"),
            Some(&999)
        );

        // Whitespace trimmed and clamped
        assert_eq!(
            cfg.min_baseline_age_hours_by_package.get("pkg_whitespace"),
            Some(&24)
        );
        // Belt-and-suspenders: untrimmed form is absent — regression in trimming would
        // leave "  pkg_whitespace  " in the map and "pkg_whitespace" absent.
        assert_eq!(
            cfg.min_baseline_age_hours_by_package
                .get("  pkg_whitespace  "),
            None
        );
    }

    #[test]
    fn parses_new_package_exemptions() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(
            file,
            "new_package_exemptions:\n  requests: \"2.30.0\"\n  lodash: \"1.0.0\"\n  '  ': \"1.0.0\""
        )
        .expect("config should be written");

        let cfg = load(&file);
        assert_eq!(
            cfg.new_package_exemptions.get("requests").unwrap(),
            "2.30.0"
        );
        assert_eq!(cfg.new_package_exemptions.get("lodash").unwrap(), "1.0.0");
        assert_eq!(cfg.new_package_exemptions.len(), 2);
    }

    #[test]
    fn rejects_new_package_exemptions_old_list_format() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "new_package_exemptions:\n  - requests\n  - lodash")
            .expect("config should be written");

        let err = load_policy_config(file.path().to_str().expect("path should be utf8"), true)
            .expect_err("old list format should be rejected");
        assert!(err.contains("list format") && err.contains("no longer supported"));
    }

    #[test]
    fn parses_new_package_exemptions_invalid_map_rejected_with_custom_error() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "new_package_exemptions:\n  requests: 1.0")
            .expect("config should be written");

        let err = load_policy_config(file.path().to_str().expect("path should be utf8"), true)
            .expect_err("invalid map format should be rejected");
        assert!(err.contains("must be strings") && err.contains("Found a non-string value."));
    }

    #[test]
    fn parses_new_package_exemptions_empty_version_removed() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "new_package_exemptions:\n  badpkg: \"\"")
            .expect("config should be written");

        let cfg = load(&file);
        assert!(
            cfg.new_package_exemptions.is_empty(),
            "empty version entries are removed with a warning"
        );
    }

    #[test]
    fn parses_new_package_exemptions_mixed_valid_and_empty() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(
            file,
            "new_package_exemptions:\n  goodpkg: \"1.0.0\"\n  badpkg: \"\""
        )
        .expect("config should be written");

        let cfg = load(&file);
        assert_eq!(cfg.new_package_exemptions.len(), 1);
        assert_eq!(cfg.new_package_exemptions.get("goodpkg").unwrap(), "1.0.0");
    }

    #[test]
    fn new_package_exemptions_whitespace_only_value_removed() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "new_package_exemptions:\n  badpkg: \"  \"")
            .expect("config should be written");

        let cfg = load(&file);
        assert!(
            cfg.new_package_exemptions.is_empty(),
            "whitespace-only value after trim should be treated as empty"
        );
    }

    #[test]
    fn new_package_exemptions_empty_key_and_empty_value_removed() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "new_package_exemptions:\n  '': ''").expect("config should be written");

        let cfg = load(&file);
        assert!(
            cfg.new_package_exemptions.is_empty(),
            "empty key with empty value should be removed"
        );
    }

    #[test]
    fn rejects_new_package_exemptions_list_whitespace_and_empty_entries() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(
            file,
            "new_package_exemptions:\n  - '  pkg  '\n  - '  '\n  - ''\n  - other"
        )
        .expect("config should be written");

        let err = load_policy_config(file.path().to_str().expect("path should be utf8"), true)
            .expect_err("list format should be rejected");
        assert!(err.contains("no longer supported"));
    }

    #[test]
    fn rejects_new_package_exemptions_list_only_whitespace_entries() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "new_package_exemptions:\n  - '  '\n  - '\t'")
            .expect("config should be written");

        let err = load_policy_config(file.path().to_str().expect("path should be utf8"), true)
            .expect_err("list format should be rejected");
        assert!(err.contains("no longer supported"));
    }

    #[test]
    fn new_package_exemptions_null_section_is_empty() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "new_package_exemptions:").expect("config should be written");

        let cfg = load(&file);
        assert!(
            cfg.new_package_exemptions.is_empty(),
            "null/empty new_package_exemptions section should produce empty map"
        );
    }

    #[test]
    fn rejects_new_package_exemptions_list_single_entry() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "new_package_exemptions:\n  - requests").expect("config should be written");

        let err = load_policy_config(file.path().to_str().expect("path should be utf8"), true)
            .expect_err("list format should be rejected");
        assert!(err.contains("no longer supported"));
    }

    #[test]
    fn accepts_new_package_exemptions_empty_list_as_no_exemptions() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "new_package_exemptions: []").expect("config should be written");

        let cfg = load(&file);
        assert!(
            cfg.new_package_exemptions.is_empty(),
            "empty list [] should be accepted as no exemptions"
        );
    }

    #[test]
    fn parses_new_package_exemptions_explicit_empty_map() {
        // An explicit empty YAML map (`{}`) must deserialise to an empty
        // HashMap — not an error.  Some users write this when clearing the
        // section without removing the key entirely.
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "new_package_exemptions: {{}}").expect("config should be written");

        let cfg = load(&file);
        assert!(
            cfg.new_package_exemptions.is_empty(),
            "explicit empty map should produce an empty exemptions map"
        );
    }

    #[test]
    fn new_package_exemptions_map_key_with_whitespace_is_trimmed() {
        // Keys with surrounding whitespace must be trimmed so that the lookup
        // `policy.new_package_exemptions.get("requests")` succeeds — the raw
        // YAML key is `"  requests  "` here.
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "new_package_exemptions:\n  '  requests  ': \"1.0.0\"")
            .expect("config should be written");

        let cfg = load(&file);
        assert_eq!(cfg.new_package_exemptions.len(), 1);
        assert_eq!(
            cfg.new_package_exemptions.get("requests"),
            Some(&"1.0.0".to_string()),
            "key must be trimmed from '  requests  ' to 'requests'"
        );
        assert!(
            !cfg.new_package_exemptions.contains_key("  requests  "),
            "untrimmed key must not be present"
        );
    }

    #[test]
    fn parses_sensitive_file_access_allowlist() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(
            file,
            "sensitive_file_access_allowlist:\n  my-pkg:\n    - .env\n    - /etc/passwd\n    - '  '"
        )
        .expect("config should be written");

        let cfg = load(&file);
        let list = cfg.sensitive_file_access_allowlist.get("my-pkg").unwrap();
        assert!(list.contains(".env"));
        assert!(list.contains("/etc/passwd"));
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn parses_internal_package_exemptions() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(
            file,
            "internal_package_exemptions:\n  - internal-pkg-logger\n  - '  internal-thing  '\n  - '  '"
        )
        .expect("config should be written");

        let cfg = load(&file);
        assert!(
            cfg.internal_package_exemptions
                .contains("internal-pkg-logger")
        );
        // Trimmed of surrounding whitespace, blank entries dropped.
        assert!(cfg.internal_package_exemptions.contains("internal-thing"));
        assert_eq!(cfg.internal_package_exemptions.len(), 2);
    }

    #[test]
    fn missing_internal_package_exemptions_defaults_empty() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "baseline_count: 2").expect("config should be written");

        let cfg = load(&file);
        assert!(cfg.internal_package_exemptions.is_empty());
    }

    #[test]
    fn parses_release_burst_threshold_override() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "release_burst_threshold: 3").expect("config should be written");

        let cfg = load(&file);
        assert_eq!(cfg.release_burst_threshold, Some(3));
        assert_eq!(cfg.release_burst_window_hours, 24);
        assert!(cfg.minimum_release_age_package.is_none());
        assert!(cfg.git_clone_allowlist.is_empty());
    }

    #[test]
    fn release_burst_threshold_zero_disables_checker() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "release_burst_threshold: 0").expect("config should be written");
        assert!(load(&file).release_burst_threshold.is_none());
    }

    #[test]
    fn baseline_count_zero_falls_back_to_default_two() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "baseline_count: 0").expect("config should be written");
        assert_eq!(load(&file).baseline_count, 2);
    }

    #[test]
    fn trims_package_keys_for_baseline_and_age_policies() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(
            file,
            "baseline_overrides:\n  \"  requests  \":\n    baseline-1: \"2.30.0\"\nmin_baseline_age_hours:\n  \"  requests  \": 36"
        )
        .expect("config should be written");

        let cfg = load(&file);
        assert_eq!(
            cfg.baseline_overrides.get("requests"),
            Some(&(Some("2.30.0".to_string()), None))
        );
        assert_eq!(
            cfg.min_baseline_age_hours_by_package.get("requests"),
            Some(&36)
        );
    }

    #[test]
    fn parses_release_burst_window_hours_override() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "release_burst_window_hours: 12").expect("config should be written");
        assert_eq!(load(&file).release_burst_window_hours, 12);
    }

    #[test]
    fn release_burst_window_hours_zero_falls_back_to_24() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "release_burst_window_hours: 0").expect("config should be written");
        assert_eq!(load(&file).release_burst_window_hours, 24);
    }

    #[test]
    fn probe_timeout_defaults_to_300_and_can_be_overridden() {
        let empty = NamedTempFile::new().expect("temp file should be created");
        assert_eq!(load(&empty).probe_timeout_seconds, 300);
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "probe_timeout_seconds: 900").expect("config should be written");
        assert_eq!(load(&file).probe_timeout_seconds, 900);
    }

    #[test]
    fn trace_limit_is_unset_by_default_and_read_from_the_config() {
        let empty = tempfile::NamedTempFile::new().unwrap();
        assert_eq!(load(&empty).trace_limit, None);
        for (yaml, expected) in [
            ("trace_limit: 512m", Some("512m")),
            ("trace_limit: \"1g\"", Some("1g")),
            ("trace_limit: '  65536k '", Some("65536k")),
            // Not a size, zero or empty: ignored with a warning, the default applies.
            ("trace_limit: abc", None),
            ("trace_limit: 0", None),
            ("trace_limit: 12x", None),
            ("trace_limit: ''", None),
            ("trace_limit: -5m", None),
        ] {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            writeln!(file, "{yaml}").unwrap();
            assert_eq!(load(&file).trace_limit.as_deref(), expected, "{yaml}");
        }
    }

    #[test]
    fn probe_timeout_zero_falls_back_to_300_rather_than_disabling_it() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "probe_timeout_seconds: 0").expect("config should be written");
        assert_eq!(load(&file).probe_timeout_seconds, 300);
    }

    #[test]
    fn python_version_config_is_validated_against_the_supported_table() {
        let mut ok = NamedTempFile::new().expect("temp file should be created");
        writeln!(ok, "python_version: \"3.11\"").expect("config should be written");
        assert_eq!(load(&ok).python_version.as_deref(), Some("3.11"));
        let mut patch = NamedTempFile::new().expect("temp file should be created");
        writeln!(patch, "python_version: \"3.12.4\"").expect("config should be written");
        assert_eq!(load(&patch).python_version.as_deref(), Some("3.12"));
        let empty = NamedTempFile::new().expect("temp file should be created");
        assert_eq!(load(&empty).python_version, None);
        let mut bad = NamedTempFile::new().expect("temp file should be created");
        writeln!(bad, "python_version: \"3.8\"").expect("config should be written");
        let err = load_policy_config(bad.path().to_str().unwrap(), true)
            .expect_err("unsupported python_version must be a hard error");
        assert!(err.contains("not a supported Python version"), "{err}");
        assert!(err.contains("GYRSEEK_PY_SCANNER_IMAGE"), "{err}");
    }

    #[test]
    fn node_version_config_is_validated_against_the_supported_table() {
        let mut ok = NamedTempFile::new().expect("temp file should be created");
        writeln!(ok, "node_version: \"22\"").expect("config should be written");
        assert_eq!(load(&ok).node_version.as_deref(), Some("22"));
        let mut v = NamedTempFile::new().expect("temp file should be created");
        writeln!(v, "node_version: v20.11.0").expect("config should be written");
        assert_eq!(load(&v).node_version.as_deref(), Some("20"));
        let mut bad = NamedTempFile::new().expect("temp file should be created");
        writeln!(bad, "node_version: \"16\"").expect("config should be written");
        let err = load_policy_config(bad.path().to_str().unwrap(), true)
            .expect_err("unsupported node_version must be a hard error");
        assert!(err.contains("not a supported Node version"), "{err}");
        assert!(err.contains("GYRSEEK_NPM_SCANNER_IMAGE"), "{err}");
    }

    #[test]
    fn runtime_and_timeout_config_edge_cases() {
        let parse = |yaml: &str| {
            let mut f = NamedTempFile::new().expect("temp file should be created");
            writeln!(f, "{yaml}").expect("config should be written");
            load_policy_config(f.path().to_str().unwrap(), true)
        };
        // An unquoted integer for node_version is read as written; surrounding spaces and a
        // v-prefix are tolerated.
        assert_eq!(
            parse("node_version: 22").unwrap().node_version.as_deref(),
            Some("22")
        );
        assert_eq!(
            parse("node_version: \" v24 \"")
                .unwrap()
                .node_version
                .as_deref(),
            Some("24")
        );
        assert_eq!(
            parse("python_version: \" 3.12 \"")
                .unwrap()
                .python_version
                .as_deref(),
            Some("3.12")
        );
        // null and absent mean "decide from the project".
        assert_eq!(parse("python_version: ~").unwrap().python_version, None);
        assert_eq!(parse("node_version:").unwrap().node_version, None);
        // Empty, unsupported and nonsense values are hard errors, never a silent default.
        for bad in [
            "python_version: \"\"",
            "python_version: \"3\"",
            "python_version: \"3.9\"",
            "python_version: \"3.15\"",
            "python_version: pypy3.10",
            "python_version: [3.12]",
            "node_version: \"\"",
            "node_version: \"18\"",
            "node_version: lts/*",
            "node_version: {a: b}",
        ] {
            assert!(parse(bad).is_err(), "{bad} must be rejected");
        }
        // The timeout: a positive number is used, anything else is rejected or replaced by the default,
        // never accepted as "no limit".
        assert_eq!(
            parse("probe_timeout_seconds: 1")
                .unwrap()
                .probe_timeout_seconds,
            1
        );
        assert_eq!(
            parse("probe_timeout_seconds: 86400")
                .unwrap()
                .probe_timeout_seconds,
            86400
        );
        assert_eq!(
            parse("probe_timeout_seconds: 0")
                .unwrap()
                .probe_timeout_seconds,
            300
        );
        for bad in [
            "probe_timeout_seconds: -5",
            "probe_timeout_seconds: abc",
            "probe_timeout_seconds: 1.5",
            "probe_timeout_seconds: [1]",
            "probe_timeout_seconds: 99999999999999999999999",
        ] {
            assert!(parse(bad).is_err(), "{bad} must be rejected");
        }
        assert_eq!(
            parse("probe_timeout_seconds:")
                .unwrap()
                .probe_timeout_seconds,
            300
        );
    }

    #[test]
    fn unquoted_python_version_keeps_its_trailing_zero() {
        // serde_yaml hands a string field the scalar's original text, so an unquoted
        // 3.10 must not turn into 3.1 (which is not a supported Python).
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "python_version: 3.10").expect("config should be written");
        assert_eq!(load(&file).python_version.as_deref(), Some("3.10"));
    }

    #[test]
    fn parses_minimum_release_age_package_override() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "minimum_release_age_package: 7").expect("config should be written");
        assert_eq!(load(&file).minimum_release_age_package, Some(7));
    }

    #[test]
    fn minimum_release_age_package_zero_disables_policy() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(file, "minimum_release_age_package: 0").expect("config should be written");
        assert!(load(&file).minimum_release_age_package.is_none());
    }

    #[test]
    fn parses_git_clone_allowlist() {
        let mut file = NamedTempFile::new().expect("temp file should be created");
        writeln!(
            file,
            "git_clone_allowlist:\n  my-pkg:\n    - https://github.com/acme/repo.git\n    - '  '"
        )
        .expect("config should be written");

        let cfg = load(&file);
        let list = cfg.git_clone_allowlist.get("my-pkg").unwrap();
        assert!(list.contains("https://github.com/acme/repo.git"));
        assert_eq!(list.len(), 1);
    }

    #[test]
    fn parse_list_map_empty_value_set_drops_key() {
        // A package key whose entire value list is blank/whitespace must not be
        // inserted into the allowlist — operator has no protection for that key
        // and must see a warning (FIXED #363).
        let yaml = concat!(
            "git_clone_allowlist:\n",
            "  my-pkg:\n",
            "    - \"  \"\n", // whitespace-only — filtered by parse_list
            "    - \"\"\n",   // empty — filtered by parse_list
            "  other-pkg:\n",
            "    - https://github.com/acme/repo.git\n",
        );
        let mut file = NamedTempFile::new().expect("temp file");
        writeln!(file, "{}", yaml).expect("write");
        let cfg = load(&file);

        assert!(
            !cfg.git_clone_allowlist.contains_key("my-pkg"),
            "key with only blank values must not appear in the allowlist"
        );
        assert!(
            cfg.git_clone_allowlist.contains_key("other-pkg"),
            "key with valid values must be present"
        );
    }

    fn load_yaml(yaml: &str) -> super::PolicyConfig {
        let mut file = NamedTempFile::new().expect("temp file");
        writeln!(file, "{yaml}").expect("write");
        load(&file)
    }

    #[test]
    fn allow_run_is_off_unless_the_config_asks_for_it() {
        // The defensive default: a clear report does not imply an install.
        let cfg = load_yaml("baseline_count: 2");
        assert!(!cfg.allow_run);
        let on = load_yaml("allow_run: true");
        assert!(on.allow_run);
        let off = load_yaml("allow_run: false");
        assert!(!off.allow_run);
    }

    #[test]
    fn import_scanning_is_on_by_default_with_the_install_timeout() {
        let cfg = load_yaml("baseline_count: 2");
        assert!(cfg.import_scan);
        assert_eq!(cfg.import_timeout_seconds, 300);
    }

    #[test]
    fn import_scanning_can_be_switched_off_and_given_its_own_timeout() {
        let cfg =
            load_yaml("import_scan: false\nimport_timeout_seconds: 90\nprobe_timeout_seconds: 600");
        assert!(!cfg.import_scan);
        assert_eq!(cfg.import_timeout_seconds, 90);
        assert_eq!(cfg.probe_timeout_seconds, 600);
    }

    #[test]
    fn a_zero_import_timeout_falls_back_to_300_rather_than_disabling_it() {
        assert_eq!(
            load_yaml("import_timeout_seconds: 0").import_timeout_seconds,
            300
        );
    }

    #[test]
    fn import_allowlists_are_read_separately_from_the_install_ones() {
        let cfg = load_yaml(
            r#"
process_exec_allowlist:
  pkg: ["Curl"]
import_process_exec_allowlist:
  pkg: ["ldconfig|-p"]
import_ip_allowlist:
  - "203.0.113.7"
  - pkg: ["::ffff:198.51.100.1"]
import_domain_allowlist:
  - "Example.org."
import_git_clone_allowlist:
  pkg: ["https://GitHub.com/acme/Repo.git"]
import_artifact_allowlist:
  pkg: ["binary|/work/x"]
import_sensitive_file_access_allowlist:
  pkg: ["/home/gyrseek/.config/x", "*"]
"#,
        );
        assert_eq!(
            cfg.process_exec_allowlist["pkg"],
            ["curl".to_string()].into()
        );
        let import = &cfg.import_allowlists;
        assert_eq!(
            import.process_exec["pkg"],
            ["ldconfig|-p".to_string()].into()
        );
        assert!(import.ip["*"].contains("203.0.113.7"));
        assert!(import.ip["pkg"].contains("198.51.100.1"));
        assert!(import.domain["*"].contains("example.org"));
        assert!(import.git_clone["pkg"].contains("https://github.com/acme/repo.git"));
        assert!(import.artifact["pkg"].contains("binary|/work/x"));
        // A broad entry is dropped here as it is for the install-time key.
        assert_eq!(import.sensitive_file["pkg"].len(), 1);
        // Nothing leaked across.
        assert!(cfg.ip_allowlist.is_empty() && cfg.domain_allowlist.is_empty());
    }

    #[test]
    fn import_allowlists_reject_the_same_things_the_install_ones_do() {
        let cfg = load_yaml(
            r#"
import_process_exec_allowlist:
  "*": ["bun"]
import_domain_allowlist:
  - "com"
import_ip_allowlist:
  - "not-an-ip"
"#,
        );
        assert!(cfg.import_allowlists.process_exec.is_empty());
        assert!(cfg.import_allowlists.domain.is_empty());
        assert!(cfg.import_allowlists.ip.is_empty());
    }

    #[test]
    fn no_import_scan_is_consumed_wherever_it_appears() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let (rest, found) = super::take_flag(
            args(&["--no-import-scan", "npm", "install"]),
            "--no-import-scan",
        );
        assert!(found);
        assert_eq!(rest, args(&["npm", "install"]));
        let (rest, found) = super::take_flag(
            args(&["pip", "install", "x", "--no-import-scan"]),
            "--no-import-scan",
        );
        assert!(found);
        assert_eq!(rest, args(&["pip", "install", "x"]));
        let (rest, found) = super::take_flag(args(&["pip", "install", "x"]), "--no-import-scan");
        assert!(!found);
        assert_eq!(rest.len(), 3);
    }

    #[test]
    fn a_config_file_named_like_a_flag_is_still_the_config_value() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let (rest, found) = super::take_flag(
            args(&["--config", "--no-import-scan", "npm", "install", "pkg"]),
            "--no-import-scan",
        );
        assert!(!found);
        assert_eq!(
            rest,
            args(&["--config", "--no-import-scan", "npm", "install", "pkg"])
        );
        let (rest, found) = super::take_flag(
            args(&["-c", "p.yaml", "--no-import-scan", "npm", "install"]),
            "--no-import-scan",
        );
        assert!(found);
        assert_eq!(rest, args(&["-c", "p.yaml", "npm", "install"]));
    }

    #[test]
    fn option_zero_to_none_direct() {
        use crate::option_zero_to_none;
        assert_eq!(option_zero_to_none(Some(0), "warn"), None);
        assert_eq!(option_zero_to_none(Some(42), "warn"), Some(42));
        assert_eq!(option_zero_to_none(None, "warn"), None);
    }

    // --- gap #12: parse_global_options edge cases ---

    #[test]
    fn config_path_starting_with_dash_is_accepted() {
        // A valid (if unusual) config path that begins with '-' must not be mistaken
        // for a flag and must be forwarded verbatim to load_policy_config.
        let args = vec![
            "--config".to_string(),
            "-relative.yaml".to_string(),
            "npm".to_string(),
            "install".to_string(),
            "pkg".to_string(),
        ];
        let (manager_args, path, explicit, _) = parse_global_options(args).expect("should parse");
        assert_eq!(path, "-relative.yaml");
        assert!(explicit);
        assert_eq!(manager_args, vec!["npm", "install", "pkg"]);
    }

    #[test]
    fn config_equals_form_preserves_equals_in_path() {
        // --config=path=with=equals.yaml: only the first '=' is the separator.
        let args = vec![
            "--config=path=with=equals.yaml".to_string(),
            "pip".to_string(),
            "install".to_string(),
            "requests".to_string(),
        ];
        let (manager_args, path, explicit, _) = parse_global_options(args).expect("should parse");
        assert_eq!(path, "path=with=equals.yaml");
        assert!(explicit);
        assert_eq!(manager_args, vec!["pip", "install", "requests"]);
    }

    #[test]
    fn no_sandbox_flag_is_consumed_wherever_it_appears() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let (rest, found) = take_no_sandbox_flag(args(&["--no-sandbox", "npm", "install"]));
        assert!(found);
        assert_eq!(rest, args(&["npm", "install"]));
        let (rest, found) = take_no_sandbox_flag(args(&["npm", "install", "x", "--no-sandbox"]));
        assert!(found);
        assert_eq!(rest, args(&["npm", "install", "x"]));
        let (rest, found) = take_no_sandbox_flag(args(&["npm", "install"]));
        assert!(!found);
        assert_eq!(rest, args(&["npm", "install"]));
    }

    #[test]
    fn danger_disable_seccomp_parsing_edge_cases() {
        // (a) Flag before --config
        let args = vec![
            "--danger-disable-seccomp".to_string(),
            "--config=my.yaml".to_string(),
            "npm".to_string(),
            "install".to_string(),
        ];
        let (mgr_args, _, _, danger) = parse_global_options(args).expect("should parse");
        assert!(danger);
        assert_eq!(mgr_args, vec!["npm", "install"]);

        // (a) Flag after --config
        let args = vec![
            "--config=my.yaml".to_string(),
            "--danger-disable-seccomp".to_string(),
            "npm".to_string(),
            "install".to_string(),
        ];
        let (mgr_args, _, _, danger) = parse_global_options(args).expect("should parse");
        assert!(danger);
        assert_eq!(mgr_args, vec!["npm", "install"]);

        // (b) Multiple occurrences
        let args = vec![
            "--danger-disable-seccomp".to_string(),
            "--danger-disable-seccomp".to_string(),
            "npm".to_string(),
            "install".to_string(),
        ];
        let (mgr_args, _, _, danger) = parse_global_options(args).expect("should parse");
        assert!(danger);
        assert_eq!(mgr_args, vec!["npm", "install"]);

        // (c) Flag after manager command is forwarded/consumed globally
        let args = vec![
            "npm".to_string(),
            "install".to_string(),
            "lodash".to_string(),
            "--danger-disable-seccomp".to_string(),
        ];
        let (mgr_args, _, _, danger) = parse_global_options(args).expect("should parse");
        assert!(danger);
        assert_eq!(mgr_args, vec!["npm", "install", "lodash"]);
    }
}

pub struct GyrSeek {
    passthrough_args: Vec<String>,
    manager: String,
    /// Version ranges typed on the command line, recorded when the command is parsed and
    /// used when the forwarded command is pinned to the versions that were scanned.
    ranges: std::cell::RefCell<Vec<RangeRequest>>,
    /// Positions of the package arguments found when the command was parsed; the forwarded
    /// command is rewritten at these positions only. `None` for commands that were not parsed.
    package_args: std::cell::RefCell<Option<Vec<usize>>>,
    /// The packages were scanned from a lockfile, so the forwarded install is frozen to it.
    from_lockfile: std::cell::Cell<bool>,
    /// `--allow-run` was given, so a clear scan runs the install. Without it a
    /// clear scan reports the command it vetted and stops.
    allow_run: bool,
}

/// Builds the sandbox runner on first use, so commands that are forwarded without a scan
/// (for example `uv venv`) never pay for, or fail on, sandbox initialization. A scan that
/// needs the sandbox still fails closed: if initialization fails, gyrseek exits 1.
struct LazyRunner {
    runner: std::cell::OnceCell<Box<dyn SandboxRunner>>,
    danger_disable_seccomp: bool,
    no_sandbox: bool,
    probe_timeout_secs: usize,
    /// `Some` loads each installed package after its install (`import_scan`).
    import_timeout_secs: Option<usize>,
    trace_limit: Option<String>,
    image: ImageChoice,
    /// Set when a package-manager setting sends the install to a registry gyrseek did not scan.
    /// Checked on the first scan, so an unscanned passthrough is never refused for it.
    index_refusal: Option<String>,
}

impl LazyRunner {
    /// Exits 1 if a setting sends this install to a registry that was not scanned.
    fn check_index_settings(&self) {
        if let Some(reason) = &self.index_refusal {
            exit_with(reason);
        }
    }

    fn get(&self) -> &dyn SandboxRunner {
        self.check_index_settings();
        self.runner
            .get_or_init(|| {
                if env::var("GYRSEEK_TEST_BYPASS_RUNNER_INIT").ok().as_deref() == Some("1") {
                    return Box::new(NoopRunner) as Box<dyn SandboxRunner>;
                }
                match build_runner_from_env(
                    self.danger_disable_seccomp,
                    self.no_sandbox,
                    self.probe_timeout_secs,
                    self.import_timeout_secs,
                    self.trace_limit.clone(),
                    self.image.clone(),
                ) {
                    Ok(runner) => runner,
                    Err(e) => {
                        println!("❌ [gyrseek] Sandbox initialization failed: {}", e);
                        std::process::exit(1);
                    }
                }
            })
            .as_ref()
    }
}

struct NoopRunner;
impl SandboxRunner for NoopRunner {
    fn trace_install(&self, _: &str, _: &str, _: &str) -> Result<String, String> {
        Err("noop runner invoked".to_string())
    }
}

impl GyrSeek {
    /// Test-only: the production path always decides the opt-in explicitly. Gated so a
    /// release build does not carry an unused constructor (it warned as dead code before).
    #[cfg(test)]
    pub(crate) fn new(args: Vec<String>) -> Self {
        Self::with_allow_run(args, false)
    }

    pub(crate) fn with_allow_run(args: Vec<String>, allow_run: bool) -> Self {
        let manager = args.first().cloned().unwrap_or_default();
        Self {
            passthrough_args: args,
            manager,
            ranges: std::cell::RefCell::new(Vec::new()),
            package_args: std::cell::RefCell::new(None),
            from_lockfile: std::cell::Cell::new(false),
            allow_run,
        }
    }

    /// The one place a clear scan becomes an install. Every post-scan forward goes through here,
    /// so the opt-in cannot be missed by adding another call site — the first version of this
    /// gated only the `bulk_scan!` branch, and the five lockfile paths (`uv lock`, `uv sync`,
    /// `poetry install`, the single-package path) kept installing without it. It only announces
    /// the forward; the gate itself is in `forward_args`, so the passthroughs that install
    /// nothing (`uv venv`, `--package-lock-only`) are held back by the same check.
    fn install_after_clear_scan(&self, args: &[String]) {
        if self.allow_run {
            println!("\u{2139}\u{fe0f} [gyrseek] Forwarding command safely...");
        }
        self.forward_args(args);
    }

    /// What a clear scan reports when `--allow-run` was not given: the exact command
    /// that was vetted, so the operator can run it themselves, and nothing is installed.
    fn report_without_running(&self, args: &[String]) {
        // A URL argument can carry the operator's credentials or an access token — a mirror URL
        // expanded from a CI secret, for one — and this goes to stdout, so such a URL is reduced
        // to host and file. Only such a URL: this command is meant to be pasted, and reducing a
        // clean one would cost that for nothing (`redact_credentialed_urls`).
        let shown: Vec<String> = args.iter().map(|a| redact_credentialed_urls(a)).collect();
        let note = if shown.as_slice() == args {
            ""
        } else {
            "\nA URL above is shown by host and file only: put the original back when you run it."
        };
        println!(
            "\u{1f6d1} [gyrseek] Not running {}: `--allow-run` was not given. gyrseek \
is a scanner; running your package manager is a separate, explicit step.\n\
    {}\n\
Run that yourself, or re-run gyrseek with --allow-run to have gyrseek run it.{}",
            self.manager,
            shell_command_line(&shown),
            note
        );
    }

    pub(crate) fn parse_package_details(&self) -> (Option<String>, Option<String>) {
        parse_package_details(&self.manager, &self.passthrough_args)
    }

    /// Executes the user's raw host operation transparently.
    pub(crate) fn forward_original_command(&self) {
        self.forward_args(&self.passthrough_args);
    }

    /// Forwards the install command, but rewrites the version specifiers of the
    /// named packages to the exact versions the scanner resolved and examined.
    /// This closes the gap where an unpinned `install foo` is scanned at one
    /// version while the host manager would otherwise resolve a different one.
    /// The exact command a clear scan vetted: the typed arguments with every scanned package
    /// rewritten to the version that was examined, frozen to the lockfile where one was read.
    /// Split out of `forward_pinned_command` so `--allow-run` can report it without
    /// running it, and so both paths agree on what "what was scanned" means.
    fn pinned_install_args(&self, pins: &HashMap<String, String>) -> Vec<String> {
        let ranges = self.ranges.borrow();
        // A range is scanned at the latest version; refuse to forward if the range would
        // install something else, and say when it was replaced by the scanned version.
        match check_ranges_against_scanned(&self.manager, &ranges, pins) {
            Ok(notices) => notices.iter().for_each(|n| println!("ℹ️ [gyrseek] {n}")),
            Err(e) => exit_with(&e),
        }
        let mut pinned = rewrite_args_at(
            &self.manager,
            &self.passthrough_args,
            pins,
            &ranges,
            self.package_args.borrow().as_deref(),
        );
        if self.from_lockfile.get() {
            pinned =
                freeze_lockfile_install(&self.manager, &pinned).unwrap_or_else(|e| exit_with(&e));
            if pinned != self.passthrough_args {
                println!(
                    "ℹ️ [gyrseek] Installing exactly what was scanned: forwarding `{}` so the package manager cannot re-resolve anything the scan did not see.",
                    shell_command_line(&pinned)
                );
            }
        }
        pinned
    }

    fn forward_args(&self, args: &[String]) {
        if args.is_empty() {
            return;
        }

        // The scan read these files some time ago. If one changed since, it no longer describes
        // what the command would install — which is just as true of a command gyrseek only
        // reports as of one it runs, so this comes before the opt-in gate. It used to sit after
        // it, so the default path printed a clear report and exited 0 on a state the forwarding
        // path refused (FIXED #521). A passthrough recorded no inputs, so this is a no-op there.
        let changed = changed_inputs();
        if !changed.is_empty() {
            exit_with(&format!(
                "{} changed while gyrseek was scanning, so the scan no longer describes what would be installed. Run the command again. Failing closed.",
                changed.join(", ")
            ));
        }

        // gyrseek is a scanner. Running the package manager at all — an install, a
        // lockfile-only rewrite, `uv venv` — is the thing `--allow-run` asks for,
        // so nothing is forwarded without it. Gating here rather than at each call site means
        // a new forward cannot miss it: the first version of this gated one of six post-scan
        // branches and the other five kept running the manager regardless.
        if !self.allow_run {
            self.report_without_running(args);
            return;
        }

        match Command::new(&self.manager).args(&args[1..]).spawn() {
            Ok(mut child) => {
                // Propagate the host manager's exit status. Discarding it makes a
                // failed install (e.g. version-not-found) look successful to the
                // caller — misleading agents and breaking any CI step that checks
                // `$?` after a gyrseek-wrapped command.
                match child.wait() {
                    Ok(status) if status.success() => {}
                    Ok(status) => std::process::exit(status.code().unwrap_or(1)),
                    Err(e) => {
                        println!(
                            "❌ [gyrseek] Failed to wait on host command '{}': {}",
                            self.manager, e
                        );
                        std::process::exit(1);
                    }
                }
            }
            Err(e) => {
                // Fail closed: if we can't even launch the host command, don't
                // pretend the operation succeeded.
                println!(
                    "❌ [gyrseek] Failed to execute host command '{}': {}",
                    self.manager, e
                );
                std::process::exit(1);
            }
        }
    }

    fn parse_uv_lock_packages(&self, exempt: &HashSet<String>) -> Vec<(String, String)> {
        let Ok(content) = read_input("uv.lock") else {
            return Vec::new();
        };
        parse_uv_lock(&content, exempt)
            .unwrap_or_else(|e| exit_with(&format!("uv.lock: {e}. Failing closed.")))
    }

    fn parse_poetry_lock_packages(&self, exempt: &HashSet<String>) -> Vec<(String, String)> {
        let Ok(content) = read_input("poetry.lock") else {
            return Vec::new();
        };
        parse_poetry_lock(&content, exempt)
            .unwrap_or_else(|e| exit_with(&format!("poetry.lock: {e}. Failing closed.")))
    }

    fn parse_uv_pip_sync_packages(
        &self,
        exempt: &HashSet<String>,
    ) -> Vec<(String, Option<String>)> {
        let mut packages = Vec::new();
        for arg in self.passthrough_args.iter().skip(3) {
            if arg.starts_with('-') {
                continue;
            }

            if !fs::metadata(arg).map(|m| m.is_file()).unwrap_or(false) {
                continue;
            }

            if let Ok(content) = read_input(arg) {
                if arg.ends_with("pylock.toml") {
                    packages
                        .extend(parse_pylock(&content, exempt).unwrap_or_else(|e| {
                            exit_with(&format!("{arg}: {e}. Failing closed."))
                        }));
                } else {
                    packages.extend(parse_requirements_packages_from_content(&content));
                }
            }
        }

        packages
    }

    fn parse_python_install_packages(&self) -> Vec<(String, Option<String>)> {
        let targets =
            parse_python_install_targets(&self.passthrough_args).unwrap_or_else(|e| exit_with(&e));
        *self.ranges.borrow_mut() = targets.ranges;
        *self.package_args.borrow_mut() = Some(targets.package_args);
        targets.packages
    }

    fn parse_npm_install_packages(
        &self,
        exempt: &HashSet<String>,
    ) -> Vec<(String, Option<String>)> {
        let targets = parse_npm_install_targets_with(&self.passthrough_args, exempt)
            .unwrap_or_else(|e| exit_with(&e));
        self.from_lockfile.set(targets.from_lockfile);
        *self.ranges.borrow_mut() = targets.ranges;
        *self.package_args.borrow_mut() = Some(targets.package_args);
        targets.packages
    }

    fn parse_uv_lock_upgrade_packages(&self) -> Vec<String> {
        parse_uv_lock_upgrade_packages_from_args(&self.passthrough_args)
    }
}

struct ScanTimer(std::time::Instant);
impl ScanTimer {
    fn start() -> Self {
        Self(std::time::Instant::now())
    }
}
impl Drop for ScanTimer {
    fn drop(&mut self) {
        let elapsed = self.0.elapsed();
        let ms = elapsed.as_secs_f64() * 1000.0;
        if ms >= 1000.0 {
            println!("⏱️ [gyrseek] Checks completed in {:.2}s", ms / 1000.0);
        } else {
            println!("⏱️ [gyrseek] Checks completed in {:.0}ms", ms);
        }
    }
}

async fn scan_with_cache(
    cache: &mut HashMap<String, ScanReport>,
    runner: &dyn SandboxRunner,
    manager: &str,
    pkg_name: &str,
    tgt_version: &str,
    policy: &PolicyConfig,
) -> ScanReport {
    let _scan_timer = ScanTimer::start();
    let key = format!("{}|{}|{}", manager, pkg_name, tgt_version);
    if let Some(cached) = cache.get(&key) {
        println!(
            "🧠 [gyrseek] Cache hit for '{}@{}' in current run.",
            pkg_name, tgt_version
        );
        return cached.clone();
    }

    let result = scan_package_versions(runner, manager, pkg_name, tgt_version, policy).await;
    cache.insert(key, result.clone());
    result
}

/// Scans a batch of targets. On success returns the resolved-version pins
/// (requested package name -> concrete version actually examined) so callers
/// can pin the forwarded command. Returns `None` if any target is blocked.
async fn scan_many_with_cache(
    cache: &mut HashMap<String, ScanReport>,
    runner: &dyn SandboxRunner,
    manager: &str,
    targets: Vec<(String, String)>,
    policy: &PolicyConfig,
) -> Option<HashMap<String, String>> {
    let _scan_timer = ScanTimer::start();
    let mut pins: HashMap<String, String> = HashMap::new();
    let mut uncached: Vec<(String, String)> = Vec::new();

    for (pkg_name, tgt_version) in targets {
        let key = format!("{}|{}|{}", manager, pkg_name, tgt_version);
        if let Some(cached) = cache.get(&key) {
            println!(
                "🧠 [gyrseek] Cache hit for '{}@{}' in current run.",
                pkg_name, tgt_version
            );
            if !cached.allowed {
                return None;
            }
            pins.insert(pkg_name, cached.resolved_version.clone());
            continue;
        }
        uncached.push((pkg_name, tgt_version));
    }

    if uncached.is_empty() {
        return Some(pins);
    }

    let batch_results = scan_packages_versions(runner, manager, &uncached, policy).await;

    for (pkg_name, tgt_version) in uncached {
        let report = batch_results
            .get(&format!("{}|{}", pkg_name, tgt_version))
            .cloned()
            .unwrap_or_else(|| ScanReport {
                allowed: false,
                resolved_version: tgt_version.clone(),
                blocked_reasons: vec!["scan_failed".to_string()],
            });
        let key = format!("{}|{}|{}", manager, pkg_name, tgt_version);
        cache.insert(key, report.clone());
        if !report.allowed {
            return None;
        }
        pins.insert(pkg_name, report.resolved_version);
    }

    Some(pins)
}

async fn scan_targets(
    scan_cache: &mut HashMap<String, ScanReport>,
    runner: &dyn SandboxRunner,
    manager: &str,
    targets: Vec<(String, String)>,
    policy: &PolicyConfig,
) -> Option<HashMap<String, String>> {
    // The scan describes the public release; a lockfile may pin something else (FIXED #447, #452).
    #[cfg(any(debug_assertions, test))]
    let skip_lock_verify = env::var("GYRSEEK_TEST_SKIP_LOCK_VERIFY").is_ok();
    #[cfg(not(any(debug_assertions, test)))]
    let skip_lock_verify = false;
    if !skip_lock_verify
        && let Err(e) = lock_verify::verify_lockfile_artifacts(
            manager,
            &recorded_inputs(),
            &targets,
            &policy.internal_package_exemptions,
            !policy.trusted_index_hosts.is_empty(),
        )
        .await
    {
        println!("❌ [gyrseek] {e}");
        return None;
    }
    report_local_lockfile_entries();
    report_bundled_lockfile_entries();
    scan_many_with_cache(scan_cache, runner, manager, targets, policy).await
}

/// Names the lockfile entries left out of the scan because they are local, so a clear report is
/// not read as covering them (FIXED #522). They are the operator's own code — a sibling in the
/// same repository, the project itself — and have no published version history to diff against,
/// so gyrseek cannot compare them; the install that follows still installs them, and their
/// install scripts still run. Refusing the whole lockfile over them would make gyrseek unusable
/// in any monorepo, so it says what it did not look at instead.
fn report_local_lockfile_entries() {
    let local = local_lockfile_entries();
    if local.is_empty() {
        return;
    }
    println!(
        "\u{2139}\u{fe0f} [gyrseek] {} local lockfile entr{} not compared: {}. They are your own code, not published releases, so there is no version history to diff them against — but the install still installs them, and their install scripts still run. A clear report below does not cover them.",
        local.len(),
        if local.len() == 1 { "y is" } else { "ies are" },
        local.join(", ")
    );
}

/// Explains why `Testing N package(s)` is not the whole tree when a package carries its
/// dependencies inside its own tarball. This is an explanation of the count, not a gap: a bundled
/// copy has no published releases of its own to diff against, and it is covered by the scan of the
/// package that carries it — its files arrive in that package's install, so they are in its trace
/// and its artifact inventory, compared against what the earlier versions carried (FIXED #529).
/// The one exception is a carrier listed in `internal_package_exemptions`, which gyrseek skips
/// entirely: nothing is scanned then, and the notice says so rather than claiming cover it does not
/// have.
fn report_bundled_lockfile_entries() {
    let bundled = bundled_lockfile_entries();
    if bundled.is_empty() {
        return;
    }
    const SHOWN: usize = 5;
    let more = bundled.len().saturating_sub(SHOWN);
    let names = bundled
        .iter()
        .take(SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let and_more = if more > 0 {
        format!(", and {more} more")
    } else {
        String::new()
    };
    println!(
        "\u{2139}\u{fe0f} [gyrseek] {} bundled dependenc{} not scanned separately: {names}{and_more}. They ship inside another package's tarball rather than being downloaded on their own, so they have no published releases to compare against — they are covered by the scan of the package that carries them, whose install and installed files include them — unless that package is in `internal_package_exemptions`, which skips it entirely, in which case neither is scanned.",
        bundled.len(),
        if bundled.len() == 1 {
            "y is"
        } else {
            "ies are"
        },
    );
}

enum ForwardMode {
    Original,
    Pinned,
}

/// A command line as a shell would read it back. An argument holding anything the shell acts
/// on — a space above all — is single-quoted, so the `--target /tmp/site packages` an operator
/// pastes cannot split into a second install target; a plain argument is printed bare, which is
/// almost always the case. Quoting is by outcome, not by taste: the printed line must spawn the
/// same argv gyrseek scanned.
fn shell_command_line(args: &[String]) -> String {
    args.iter()
        .map(|arg| {
            if !arg.is_empty()
                && arg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_./:=@+,".contains(c))
            {
                arg.clone()
            } else {
                format!("'{}'", arg.replace('\'', r#"'"'"'"#))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn exit_with(msg: &str) -> ! {
    println!("❌ [gyrseek] {}", msg);
    std::process::exit(1)
}

pub async fn run(args: Vec<String>) {
    // Handle --version/-V as a top-level flag before anything else so it works
    // without a config file, Docker, or a recognized manager subcommand. Only
    // the first arg is checked so a forwarded command's own --version flag
    // (e.g. `gyrseek pip install foo --version`) is left untouched.
    if matches!(
        args.first().map(String::as_str),
        Some("--version") | Some("-V")
    ) {
        println!("gyrseek {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let (args, no_sandbox) = take_no_sandbox_flag(args);
    let (args, no_import_scan) = take_flag(args, "--no-import-scan");
    let (args, allow_run) = take_allow_run_flag(args);
    let (args, config_path, config_explicit, danger_disable_seccomp) =
        match parse_global_options(args) {
            Ok(v) => v,
            Err(e) => {
                println!("❌ [gyrseek] {}", e);
                std::process::exit(1);
            }
        };

    let mut policy = match load_policy_config(&config_path, config_explicit) {
        Ok(v) => v,
        Err(e) => {
            println!("❌ [gyrseek] {}", e);
            std::process::exit(1);
        }
    };
    if no_import_scan {
        policy.import_scan = false;
    }

    let total_ips: usize = policy.ip_allowlist.values().map(|s| s.len()).sum();
    if total_ips > 0 {
        println!(
            "ℹ️ [gyrseek] Loaded {} allowlisted IP(s) from {}",
            total_ips, config_path
        );
    }
    let total_domains: usize = policy.domain_allowlist.values().map(|s| s.len()).sum();
    if total_domains > 0 {
        println!(
            "ℹ️ [gyrseek] Loaded {} allowlisted domain(s) from {}",
            total_domains, config_path
        );
    }
    if !policy.git_clone_allowlist.is_empty() {
        println!(
            "ℹ️ [gyrseek] Loaded git clone allowlist for {} package(s) from {}",
            policy.git_clone_allowlist.len(),
            config_path
        );
    }
    if !policy.artifact_allowlist.is_empty() {
        println!(
            "ℹ️ [gyrseek] Loaded artifact allowlist for {} package(s) from {}",
            policy.artifact_allowlist.len(),
            config_path
        );
    }
    if !policy.sensitive_file_access_allowlist.is_empty() {
        println!(
            "ℹ️ [gyrseek] Loaded sensitive file access allowlist for {} package(s) from {}",
            policy.sensitive_file_access_allowlist.len(),
            config_path
        );
    }
    if !policy.process_exec_allowlist.is_empty() {
        println!(
            "ℹ️ [gyrseek] Loaded process exec allowlist for {} package(s) from {}",
            policy.process_exec_allowlist.len(),
            config_path
        );
    }
    if !policy.baseline_overrides.is_empty() {
        println!(
            "ℹ️ [gyrseek] Loaded {} baseline override package(s) from {}",
            policy.baseline_overrides.len(),
            config_path
        );
    }
    let os = std::env::consts::OS;
    let sandbox_mode = if no_sandbox { "host" } else { "docker" };
    println!("🖥️ [gyrseek] OS: {} | Sandbox mode: {}", os, sandbox_mode);
    if !policy.min_baseline_age_hours_by_package.is_empty() {
        println!(
            "ℹ️ [gyrseek] Loaded per-package min_baseline_age_hours for {} package(s)",
            policy.min_baseline_age_hours_by_package.len()
        );
    }
    if !policy.new_package_exemptions.is_empty() {
        println!(
            "ℹ️ [gyrseek] Loaded new package exemptions for {} package(s)",
            policy.new_package_exemptions.len()
        );
    }
    if !policy.internal_package_exemptions.is_empty() {
        println!(
            "ℹ️ [gyrseek] Loaded internal package exemptions for {} package(s)",
            policy.internal_package_exemptions.len()
        );
    }
    if let Some(threshold) = policy.release_burst_threshold {
        println!(
            "ℹ️ [gyrseek] Release burst checker enabled (threshold={} releases/{}h)",
            threshold, policy.release_burst_window_hours
        );
    }
    if policy.probe_timeout_seconds != DEFAULT_PROBE_TIMEOUT_SECS {
        println!(
            "ℹ️ [gyrseek] Probe timeout set to {}s (probe_timeout_seconds)",
            policy.probe_timeout_seconds
        );
    }
    if !policy.import_scan {
        println!(
            "ℹ️ [gyrseek] Import scanning is off: installed packages are not loaded in the sandbox."
        );
    } else if policy.import_timeout_seconds != DEFAULT_PROBE_TIMEOUT_SECS {
        println!(
            "ℹ️ [gyrseek] Import timeout set to {}s (import_timeout_seconds)",
            policy.import_timeout_seconds
        );
    }
    if let Some(limit) = &policy.trace_limit {
        println!("ℹ️ [gyrseek] Probe trace limit set to {limit} (trace_limit)");
    }
    if let Some(days) = policy.minimum_release_age_package {
        println!(
            "ℹ️ [gyrseek] Minimum release age policy enabled (minimum_release_age_package={} day(s))",
            days
        );
    }

    // The flag turns installing on for one run; the config key is a standing choice. Either is
    // enough, and there is deliberately no form that turns it off again: this is an opt-in to
    // acting on a clear report, so the only question is whether the operator asked for it.
    let allow_run = allow_run || policy.allow_run;
    if policy.allow_run {
        println!(
            "\u{2139}\u{fe0f} [gyrseek] allow_run is set in the config: a clear scan will run the install without --allow-run"
        );
    }
    let eye = GyrSeek::with_allow_run(args, allow_run);

    // Fail closed for unrecognized managers. gyrseek's contract is "I scanned
    // this before forwarding it" — silently forwarding an unscanned command
    // violates that contract and provides false assurance in a security pipeline.
    const SUPPORTED_MANAGERS: &[&str] = &["pip", "pip3", "uv", "poetry", "npm", "pnpm"];
    if !SUPPORTED_MANAGERS.contains(&eye.manager.as_str()) {
        println!(
            "❌ [gyrseek] Unrecognized manager '{}'. Supported managers: {}. Failing closed.",
            eye.manager,
            SUPPORTED_MANAGERS.join(", ")
        );
        std::process::exit(1);
    }

    let mut scan_cache: HashMap<String, ScanReport> = HashMap::new();
    let image = select_for_manager(
        &eye.manager,
        policy.python_version.as_deref(),
        policy.node_version.as_deref(),
        &env::current_dir().unwrap_or_default(),
    );
    if !no_sandbox {
        println!("ℹ️ [gyrseek] Sandbox {}", image.description);
    }
    let runner = LazyRunner {
        runner: std::cell::OnceCell::new(),
        danger_disable_seccomp,
        no_sandbox,
        probe_timeout_secs: policy.probe_timeout_seconds,
        import_timeout_secs: policy.import_scan.then_some(policy.import_timeout_seconds),
        trace_limit: policy.trace_limit.clone(),
        image,
        index_refusal: index_settings::refusal(
            &eye.manager,
            &eye.passthrough_args,
            &index_settings::Settings::from_process(),
            &policy.trusted_index_hosts,
        ),
    };

    if eye.manager == "uv" && eye.passthrough_args.get(1).map(String::as_str) == Some("lock") {
        let upgrade_packages = eye.parse_uv_lock_upgrade_packages();
        let upgrade_all = eye
            .passthrough_args
            .iter()
            .any(|arg| arg == "-U" || arg == "--upgrade");

        if !upgrade_packages.is_empty() {
            let targets: Vec<(String, String)> = upgrade_packages
                .into_iter()
                .map(|pkg_name| (pkg_name, "latest".to_string()))
                .collect();
            println!(
                "🛡️ [gyrseek] 'uv lock' update detected. Testing {} target package(s)...",
                targets.len()
            );
            if scan_targets(
                &mut scan_cache,
                runner.get(),
                &eye.manager,
                targets,
                &policy,
            )
            .await
            .is_none()
            {
                std::process::exit(1);
            }
            println!("\n✅ [gyrseek] Clear behavioral report for uv lock update targets.");
            eye.install_after_clear_scan(&eye.passthrough_args);
            return;
        }

        let lock_packages = eye.parse_uv_lock_packages(&policy.internal_package_exemptions);
        if lock_packages.is_empty() {
            exit_with("'uv lock' detected but no packages found in uv.lock. Failing closed.");
        }

        let lock_label = if upgrade_all {
            "uv lock --upgrade"
        } else {
            "uv lock"
        };
        println!(
            "🛡️ [gyrseek] '{}' detected. Testing {} locked package(s) from uv.lock...",
            lock_label,
            lock_packages.len()
        );

        if scan_targets(
            &mut scan_cache,
            runner.get(),
            &eye.manager,
            lock_packages,
            &policy,
        )
        .await
        .is_none()
        {
            std::process::exit(1);
        }
        println!("\n✅ [gyrseek] Clear behavioral report for uv lock package set.");
        eye.install_after_clear_scan(&eye.passthrough_args);
        return;
    }

    if eye.manager == "poetry"
        && (eye.passthrough_args.get(1).map(String::as_str) == Some("install")
            || eye.passthrough_args.get(1).map(String::as_str) == Some("update")
            || eye.passthrough_args.get(1).map(String::as_str) == Some("lock"))
    {
        let poetry_cmd = eye
            .passthrough_args
            .get(1)
            .map(String::as_str)
            .unwrap_or("install");
        let lock_packages = eye.parse_poetry_lock_packages(&policy.internal_package_exemptions);
        if lock_packages.is_empty() {
            exit_with(&format!(
                "'poetry {}' detected but no packages found in poetry.lock. Failing closed.",
                poetry_cmd
            ));
        }

        println!(
            "🛡️ [gyrseek] 'poetry {}' detected. Testing {} locked package(s) from poetry.lock...",
            poetry_cmd,
            lock_packages.len()
        );

        if scan_targets(
            &mut scan_cache,
            runner.get(),
            &eye.manager,
            lock_packages,
            &policy,
        )
        .await
        .is_none()
        {
            std::process::exit(1);
        }

        println!("\n✅ [gyrseek] Clear behavioral report for poetry lock package set.");
        eye.install_after_clear_scan(&eye.passthrough_args);
        return;
    }

    // Shared bulk-scan body for the manager branches that parse a package list,
    // scan it, and forward on a clean report. Only the diagnostic strings differ
    // between branches, so they are passed in verbatim ($empty_msg, $testing_msg,
    // $clear_noun) to keep stdout byte-for-byte identical to the pre-refactor
    // per-branch code — the control flow and security semantics are the dedup.
    // $testing_msg is a closure of the package count so each branch keeps its own
    // wording around the count.
    macro_rules! bulk_scan {
        ($packages:expr, $mode:ident, $clear_noun:expr, $empty_msg:expr, $testing_msg:expr $(,)?) => {{
            let packages = $packages;
            if packages.is_empty() {
                exit_with($empty_msg);
            }
            println!("{}", ($testing_msg)(packages.len()));
            let targets: Vec<(String, String)> = packages
                .into_iter()
                .map(|(pkg_name, maybe_version)| {
                    (
                        pkg_name,
                        maybe_version.unwrap_or_else(|| "latest".to_string()),
                    )
                })
                .collect();
            let pins = match scan_targets(
                &mut scan_cache,
                runner.get(),
                &eye.manager,
                targets,
                &policy,
            )
            .await
            {
                Some(p) => p,
                None => std::process::exit(1),
            };
            println!(
                "\n✅ [gyrseek] Clear behavioral report for {} package set.",
                $clear_noun
            );
            let vetted = match ForwardMode::$mode {
                ForwardMode::Original => eye.passthrough_args.clone(),
                ForwardMode::Pinned => eye.pinned_install_args(&pins),
            };
            eye.install_after_clear_scan(&vetted);
            return;
        }};
    }

    if eye.manager == "uv"
        && eye.passthrough_args.get(1).map(String::as_str) == Some("pip")
        && eye.passthrough_args.get(2).map(String::as_str) == Some("sync")
    {
        bulk_scan!(
            eye.parse_uv_pip_sync_packages(&policy.internal_package_exemptions),
            Original,
            "sync",
            "'uv pip sync' detected but no parseable package entries were found. Failing closed.",
            |n| format!(
                "🛡️ [gyrseek] 'uv pip sync' detected. Testing {} package(s) from sync sources...",
                n
            )
        );
    }

    if eye.manager == "uv" && eye.passthrough_args.get(1).map(String::as_str) == Some("sync") {
        // Refused now, not after the scan.
        let frozen = freeze_uv_sync(&eye.passthrough_args).unwrap_or_else(|e| exit_with(&e));
        let lock_packages = eye.parse_uv_lock_packages(&policy.internal_package_exemptions);
        if lock_packages.is_empty() {
            exit_with("'uv sync' detected but no packages found in uv.lock. Failing closed.");
        }
        println!(
            "🛡️ [gyrseek] 'uv sync' detected. Testing {} locked package(s) from uv.lock...",
            lock_packages.len()
        );
        if scan_targets(
            &mut scan_cache,
            runner.get(),
            &eye.manager,
            lock_packages,
            &policy,
        )
        .await
        .is_none()
        {
            std::process::exit(1);
        }
        println!("\n✅ [gyrseek] Clear behavioral report for all locked packages.");
        if frozen != eye.passthrough_args {
            println!(
                "ℹ️ [gyrseek] Installing exactly what was scanned: forwarding `{}` so uv cannot re-lock anything the scan did not see.",
                shell_command_line(&frozen)
            );
        }
        eye.install_after_clear_scan(&frozen);
        return;
    }

    if (eye.manager == "pip" || eye.manager == "pip3")
        && eye.passthrough_args.get(1).map(String::as_str) == Some("install")
    {
        let manager = eye.manager.clone();
        bulk_scan!(
            eye.parse_python_install_packages(),
            Pinned,
            "pip",
            "'pip install' detected but no parseable package entries were found. Failing closed.",
            |n| format!(
                "🛡️ [gyrseek] '{}' install detected. Testing {} package(s)...",
                manager, n
            )
        );
    }

    // `uv pip install`, `uv add` and `poetry add` name packages on the command line like
    // `pip install` does, so every named package is scanned, not just the first.
    let named_install = match (
        eye.manager.as_str(),
        eye.passthrough_args.get(1).map(String::as_str),
        eye.passthrough_args.get(2).map(String::as_str),
    ) {
        ("uv", Some("pip"), Some("install")) => Some("uv pip install"),
        ("uv", Some("add"), _) => Some("uv add"),
        ("poetry", Some("add"), _) => Some("poetry add"),
        _ => None,
    };
    if let Some(command) = named_install {
        bulk_scan!(
            eye.parse_python_install_packages(),
            Pinned,
            command,
            &format!(
                "'{command}' detected but no parseable package entries were found. Failing closed."
            ),
            |n| format!("🛡️ [gyrseek] '{command}' detected. Testing {n} package(s)...")
        );
    }

    if (eye.manager == "npm" || eye.manager == "pnpm")
        && (eye.passthrough_args.get(1).map(String::as_str) == Some("install")
            || eye.passthrough_args.get(1).map(String::as_str) == Some("i")
            || eye.passthrough_args.get(1).map(String::as_str) == Some("update")
            || (eye.manager == "npm"
                && eye.passthrough_args.get(1).map(String::as_str) == Some("ci"))
            || (eye.manager == "pnpm"
                && eye.passthrough_args.get(1).map(String::as_str) == Some("add")))
    {
        if is_lockfile_only_command(&eye.passthrough_args) {
            println!(
                "ℹ️ [gyrseek] Lockfile-only command: it rewrites the lockfile and installs nothing, so there is nothing to scan yet. `--ignore-scripts` is added because npm still runs the project's own lifecycle scripts, such as `prepare`, in this mode. Scan the install that follows."
            );
            let mut args = eye.passthrough_args.clone();
            if !args.iter().any(|a| a == "--ignore-scripts") {
                args.push("--ignore-scripts".to_string());
            }
            eye.forward_args(&args);
            return;
        }

        // A redirect is the more fundamental problem and gets reported first: the uncomparable
        // targets below are refused while parsing, which happens before the runner is ever
        // touched, so without this a redirected registry came back as "cannot compare" on the
        // mixed command while the all-non-registry command named the redirect. The lockfile-only
        // passthrough above returns before this, so an unscanned command is still never refused
        // for a setting. The check only reads a decision already made at startup.
        runner.check_index_settings();

        if has_only_non_registry_npm_specs(&eye.passthrough_args) {
            // Every target here is a local path, git reference or URL: none has a published
            // version history, so none can be compared against baselines. Forwarding them
            // installed software gyrseek had no opinion about (FIXED #520, reversing the
            // forward chosen in FIXED #12). The index settings are checked above, so a
            // redirected registry is reported as that rather than as this.
            exit_with(&format!(
                "cannot compare any target of `{}`: a local path, git or URL target has no published version history, so there are no baseline versions to diff it against. gyrseek does not install what it cannot compare. Run it with {} directly if that is what you want.",
                // Redacted per argument, then quoted: a URL target would otherwise repeat the
                // operator's credentials and query token on stdout, and redacting the joined
                // line would swallow a closing quote with the query string.
                shell_command_line(
                    &eye.passthrough_args
                        .iter()
                        .map(|a| redact_urls(a))
                        .collect::<Vec<_>>(),
                ),
                eye.manager,
            ));
        }

        let npm_sub = eye
            .passthrough_args
            .get(1)
            .map(String::as_str)
            .unwrap_or("install")
            .to_string();
        bulk_scan!(
            eye.parse_npm_install_packages(&policy.internal_package_exemptions),
            Pinned,
            eye.manager.as_str(),
            &format!(
                "'{} {}' detected but no parseable package entries were found. Failing closed.",
                eye.manager, npm_sub
            ),
            |n| format!(
                "🛡️ [gyrseek] '{}' detected. Testing {} package(s)...",
                npm_sub, n
            )
        );
    }

    let (package, target_v) = eye.parse_package_details();

    if package.is_none() {
        if should_enforce_package_detection(&eye.manager, &eye.passthrough_args) {
            println!(
                "❌ [gyrseek] Expected package target could not be detected for this command. Failing closed."
            );
            std::process::exit(1);
        }
        eye.forward_original_command();
        return;
    }

    let pkg_name = package.unwrap();
    let tgt_version = target_v.unwrap_or_else(|| "latest".to_string());

    let report = scan_with_cache(
        &mut scan_cache,
        runner.get(),
        &eye.manager,
        &pkg_name,
        &tgt_version,
        &policy,
    )
    .await;

    if !report.allowed {
        std::process::exit(1);
    }

    println!("\n✅ [gyrseek] Clear behavioral report.");
    let pins = HashMap::from([(pkg_name, report.resolved_version)]);
    let pinned = eye.pinned_install_args(&pins);
    eye.install_after_clear_scan(&pinned);
}

#[cfg(test)]
mod gyrseek_tests {
    use super::{GyrSeek, shell_command_line};

    /// The command a clear scan prints is meant to be pasted, so a shell must read it back as
    /// the same argv gyrseek scanned. Checked by outcome — `sh` prints the arguments it
    /// actually got — rather than by comparing it with a hand-written expectation.
    #[test]
    fn the_printed_command_is_read_back_by_a_shell_as_the_arguments_that_were_scanned() {
        for args in [
            vec![
                "pip",
                "install",
                "six==1.16.0",
                "--target",
                "/tmp/site packages",
            ],
            vec!["npm", "install", "@scope/pkg@1.2.3"],
            vec!["pip", "install", "six==1.16.0; python_version<\"3.13\""],
            vec!["npm", "install", "it's", "a$HOME", "x;rm -rf /", "", "-"],
            // A newline, a tab, a glob, a backslash, a backtick and a non-ASCII name: a shell
            // acts on every one of them, and a path really can contain the first two.
            vec!["npm", "install", "--cache", "/tmp/a\nb", "/tmp/a\tb"],
            vec!["npm", "install", "*", "a\\b", "`id`", "pkg-ü", "--flag=a b"],
        ] {
            let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            let line = shell_command_line(&owned);
            // NUL-delimited, not line-delimited: an argument may itself contain a newline, and a
            // line-delimited read-back would report that as two arguments and hide a real pass.
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("printf '%s\\0' {line}"))
                .output()
                .expect("sh runs");
            let text = String::from_utf8_lossy(&out.stdout);
            // `split_terminator` drops only the trailing delimiter, so a broken quoting that
            // produced an extra argument is still counted rather than truncated away.
            let read_back: Vec<String> = text.split_terminator('\0').map(str::to_string).collect();
            assert_eq!(read_back, owned, "line was: {line}");
        }
        // A plain command is printed bare: the quoting must not make the common case noisy.
        assert_eq!(
            shell_command_line(&["npm".into(), "install".into(), "lodash@4.17.21".into()]),
            "npm install lodash@4.17.21"
        );
    }

    #[test]
    fn the_allow_run_flag_is_consumed_wherever_it_appears() {
        // Like --no-sandbox: it is gyrseek's own flag and must never reach the package
        // manager, which would reject it.
        for args in [
            vec!["npm", "install", "lodash", "--allow-run"],
            vec!["npm", "--allow-run", "install", "lodash"],
            vec!["--allow-run", "npm", "install", "lodash"],
        ] {
            let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            let (kept, found) = super::take_allow_run_flag(owned);
            assert!(found, "{args:?}");
            assert!(
                !kept.iter().any(|a| a == "--allow-run"),
                "the flag must be stripped: {kept:?}"
            );
            assert_eq!(kept.len(), 3, "only the flag is removed: {kept:?}");
        }
    }

    #[test]
    fn without_the_flag_nothing_is_installed_by_default() {
        // The default is scan-and-report. A clear scan is evidence; acting on it is the
        // operator's decision, so `allow_run` is false unless asked for.
        let eye = GyrSeek::new(vec!["npm".to_string(), "install".to_string()]);
        assert!(!eye.allow_run);
        let (_, found) = super::take_allow_run_flag(vec!["npm".to_string(), "install".to_string()]);
        assert!(!found, "absent flag must not be reported as present");
    }

    #[test]
    fn the_reported_command_is_the_one_that_would_have_run() {
        // The gate prints `pinned_install_args`, the same value the forward spawns, so the
        // command shown is exactly the command vetted — not the typed one.
        let eye = GyrSeek::with_allow_run(
            vec![
                "npm".to_string(),
                "install".to_string(),
                "lodash".to_string(),
            ],
            false,
        );
        let mut pins = std::collections::HashMap::new();
        pins.insert("lodash".to_string(), "4.17.21".to_string());
        *eye.package_args.borrow_mut() = Some(vec![2]);
        let reported = eye.pinned_install_args(&pins);
        assert_eq!(
            reported,
            vec!["npm", "install", "lodash@4.17.21"],
            "the unpinned argument must be reported at the scanned version"
        );
    }

    // ---------------------------------------------------------------------------
    // GyrSeek::parse_package_details tests (moved from tests/parser_tests.rs)
    // ---------------------------------------------------------------------------

    #[test]
    fn parses_uv_add_as_latest_when_unpinned() {
        let eye = GyrSeek::new(vec![
            "uv".to_string(),
            "add".to_string(),
            "pytest".to_string(),
        ]);
        let (pkg, version) = eye.parse_package_details();
        assert_eq!(pkg.as_deref(), Some("pytest"));
        assert_eq!(version, None);
    }

    #[test]
    fn parses_uv_pip_install_with_pinned_version() {
        let eye = GyrSeek::new(vec![
            "uv".to_string(),
            "pip".to_string(),
            "install".to_string(),
            "requests==2.31.0".to_string(),
        ]);
        let (pkg, version) = eye.parse_package_details();
        assert_eq!(pkg.as_deref(), Some("requests"));
        assert_eq!(version.as_deref(), Some("2.31.0"));
    }

    #[test]
    fn parses_poetry_update_as_latest_when_unpinned() {
        let eye = GyrSeek::new(vec![
            "poetry".to_string(),
            "update".to_string(),
            "pytest".to_string(),
        ]);
        let (pkg, version) = eye.parse_package_details();
        assert_eq!(pkg.as_deref(), Some("pytest"));
        assert_eq!(version, None);
    }

    #[test]
    fn ignores_non_install_commands() {
        let eye = GyrSeek::new(vec![
            "uv".to_string(),
            "run".to_string(),
            "script.py".to_string(),
        ]);
        let (pkg, version) = eye.parse_package_details();
        assert_eq!(pkg, None);
        assert_eq!(version, None);
    }

    #[test]
    fn parses_npm_install_as_latest_when_unpinned() {
        let eye = GyrSeek::new(vec![
            "npm".to_string(),
            "install".to_string(),
            "lodash".to_string(),
        ]);
        let (pkg, version) = eye.parse_package_details();
        assert_eq!(pkg.as_deref(), Some("lodash"));
        assert_eq!(version, None);
    }

    #[test]
    fn parses_npm_install_with_pinned_version() {
        let eye = GyrSeek::new(vec![
            "npm".to_string(),
            "install".to_string(),
            "lodash@4.17.21".to_string(),
        ]);
        let (pkg, version) = eye.parse_package_details();
        assert_eq!(pkg.as_deref(), Some("lodash"));
        assert_eq!(version.as_deref(), Some("4.17.21"));
    }

    #[test]
    fn parses_pnpm_add_as_latest_when_unpinned() {
        let eye = GyrSeek::new(vec![
            "pnpm".to_string(),
            "add".to_string(),
            "lodash".to_string(),
        ]);
        let (pkg, version) = eye.parse_package_details();
        assert_eq!(pkg.as_deref(), Some("lodash"));
        assert_eq!(version, None);
    }

    #[test]
    fn parses_pnpm_add_with_pinned_version() {
        let eye = GyrSeek::new(vec![
            "pnpm".to_string(),
            "add".to_string(),
            "lodash@4.17.21".to_string(),
        ]);
        let (pkg, version) = eye.parse_package_details();
        assert_eq!(pkg.as_deref(), Some("lodash"));
        assert_eq!(version.as_deref(), Some("4.17.21"));
    }

    #[test]
    fn uv_sync_has_no_single_package_target() {
        let eye = GyrSeek::new(vec!["uv".to_string(), "sync".to_string()]);
        let (pkg, version) = eye.parse_package_details();
        assert_eq!(pkg, None);
        assert_eq!(version, None);
    }

    #[derive(serde::Deserialize, Debug)]
    struct DummyExemptionConfig {
        #[serde(deserialize_with = "crate::deserialize_new_package_exemptions")]
        new_package_exemptions: std::collections::HashMap<String, String>,
    }

    #[test]
    fn test_deserialize_new_package_exemptions_map() {
        let yaml = "new_package_exemptions:\n  requests: \"1.0.0\"\n  urllib3: \"2.0.0\"";
        let cfg: DummyExemptionConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(cfg.new_package_exemptions.get("requests").unwrap(), "1.0.0");
        assert_eq!(cfg.new_package_exemptions.get("urllib3").unwrap(), "2.0.0");
    }

    #[test]
    fn test_deserialize_new_package_exemptions_invalid_map() {
        // boolean instead of string
        let yaml = "new_package_exemptions:\n  requests: true";
        let err = serde_yaml::from_str::<DummyExemptionConfig>(yaml).unwrap_err();
        assert!(err.to_string().contains("must be strings"));

        // integer instead of string
        let yaml2 = "new_package_exemptions:\n  requests: 123";
        let err2 = serde_yaml::from_str::<DummyExemptionConfig>(yaml2).unwrap_err();
        assert!(err2.to_string().contains("must be strings"));
    }

    #[test]
    fn test_deserialize_new_package_exemptions_list() {
        // empty list is allowed and yields empty map
        let yaml_empty = "new_package_exemptions: []";
        let cfg: DummyExemptionConfig = serde_yaml::from_str(yaml_empty).unwrap();
        assert!(cfg.new_package_exemptions.is_empty());

        // non-empty list is rejected
        let yaml_list = "new_package_exemptions:\n  - requests";
        let err = serde_yaml::from_str::<DummyExemptionConfig>(yaml_list).unwrap_err();
        assert!(
            err.to_string()
                .contains("list format (e.g. '- pkg') is no longer supported")
        );
    }

    #[test]
    fn test_deserialize_new_package_exemptions_null() {
        let yaml = "new_package_exemptions: null";
        let cfg: DummyExemptionConfig = serde_yaml::from_str(yaml).unwrap();
        assert!(cfg.new_package_exemptions.is_empty());
    }
}

#[cfg(test)]
mod debian_package_metadata_tests {
    //! The `.deb` is built from `[package.metadata.deb]` in `Cargo.toml`, but `release.yml` only
    //! runs on a tag or on a pull request that edits that workflow file, so nothing in `ci.yml`
    //! exercises the packaging. A pull request that renames an asset, blanks the maintainer or
    //! lets the synopsis grow would break the release at `just tag` time, which burns a version
    //! (releases are immutable and the recipe refuses a version that already has one). These
    //! checks are the cheap half of that: they validate the manifest, not the build.

    fn deb_metadata() -> toml::Value {
        let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
            .expect("Cargo.toml is readable");
        let parsed: toml::Value = manifest.parse().expect("Cargo.toml is valid TOML");
        parsed["package"]["metadata"]["deb"].clone()
    }

    fn manifest_path(relative: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
    }

    #[test]
    fn every_packaged_asset_exists() {
        // `cargo deb` fails late and obscurely on a missing asset. The binary is the one source
        // that is produced by the build rather than committed.
        let meta = deb_metadata();
        for asset in meta["assets"].as_array().expect("assets is a list") {
            let source = asset[0].as_str().expect("an asset source is a string");
            if source.starts_with("target/") {
                continue;
            }
            assert!(
                manifest_path(source).exists(),
                "packaged asset '{source}' does not exist"
            );
        }
        let license = meta["license-file"][0]
            .as_str()
            .expect("license-file names a file");
        assert!(
            manifest_path(license).exists(),
            "license-file '{license}' does not exist"
        );
    }

    #[test]
    fn the_synopsis_is_one_short_line() {
        // Debian policy: the synopsis is a single short line. `cargo deb` takes it from
        // `package.description`, and at 93 characters it wrapped onto a second line in the
        // control file, which lintian flags.
        let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
            .expect("Cargo.toml is readable");
        let parsed: toml::Value = manifest.parse().expect("Cargo.toml is valid TOML");
        let synopsis = parsed["package"]["description"]
            .as_str()
            .expect("the crate has a description");
        assert!(!synopsis.is_empty(), "the synopsis must not be empty");
        assert!(!synopsis.contains('\n'), "the synopsis must be one line");
        assert!(
            synopsis.len() <= 72,
            "the synopsis is {} characters; Debian wraps it above ~72: {synopsis:?}",
            synopsis.len()
        );
        assert!(
            !synopsis.ends_with('.'),
            "a Debian synopsis takes no trailing period: {synopsis:?}"
        );
    }

    #[test]
    fn the_maintainer_is_a_real_publishable_address() {
        // Debian puts this in the control file of every published package, so a placeholder
        // would ship. One did, briefly.
        let meta = deb_metadata();
        let maintainer = meta["maintainer"]
            .as_str()
            .expect("a maintainer is set")
            .to_ascii_lowercase();
        assert!(
            maintainer.contains('@') && maintainer.contains('<') && maintainer.contains('>'),
            "the maintainer must be `Name <email>`: {maintainer:?}"
        );
        for placeholder in ["example.", "invalid", "todo", "changeme"] {
            assert!(
                !maintainer.contains(placeholder),
                "the maintainer is still a placeholder ({placeholder}): {maintainer:?}"
            );
        }
    }
}

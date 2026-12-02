# Graph Report - gyrseek  (2026-12-02)

## Corpus Check
- 119 files · ~238,172 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 11 file(s) not represented in the graph (top: (none) 7, .npm 1, .python 1)

## Summary
- 2628 nodes · 4650 edges · 233 communities (181 shown, 52 thin omitted)
- Extraction: 94% EXTRACTED · 6% INFERRED · 0% AMBIGUOUS · INFERRED: 264 edges (avg confidence: 0.84)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `8b9790fc`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- unescape_strace_string
- check_phase
- cli_burst_exit_tests.rs
- scanning.rs
- sandbox.rs
- Bun Execution Detection & Exemptions
- FCrDNS Allowlist Verification
- High Impact
- native.sh
- NonoRunner backend
- run
- Semgrep Quick Reference
- strings
- Docker Security
- extract_process_exec_signatures
- Code Correctness Rules
- Fail-Closed Policy & Findings
- Network Anomaly Decision
- scan_r
- SandboxRunner
- npm/package.json
- index_settings.rs
- runtime_image.rs
- filter_domain_allowlisted_new_connections_with
- with
- rewrite_args_with_pinned_versions
- Custom scanner images
- Critical Impact
- parsing.rs
- index_redirect_tests.rs
- new_package_exemptions
- redirects.sh
- gyrseek
- Prevent Insecure Deserialization
- Semgrep Skill
- npm_lockfile_tests.rs
- env
- Code Security Skill
- Prevent Path Traversal
- Prevent Cross-Site Scripting (XSS)
- LLM Security Skill
- Configuration
- select_effective_baselines
- lock_verify.rs
- General Best Practices for Avoiding Race Conditions
- Semgrep Rule Creation Workflow
- collect_probe_traces
- load_policy_config
- build_docker_run_args
- deb_metadata
- Process-Execution Behavior Detection
- Prevent XML External Entity (XXE) Injection
- Part 2: Creating Custom Rules
- .new
- Architecture
- Roadmap
- LockSource
- pnpm/package.json
- gyrseek-action
- Code Best Practices
- terraform-gcp.md
- Categories
- LLM Security Guidelines (OWASP Top 10 for LLM 2025)
- classify_inventory_lines
- Network Behavior Detection
- Prevent Cross-Site Request Forgery
- Secure Kubernetes Configurations
- Secure Azure Terraform Configurations
- Interrogation
- semgrep/SKILL.md
- DOCKER_SECURITY.md
- Python
- Prevent SQL Injection
- LLM03: Secure LLM Supply Chain
- Ponytail
- classify_npm_spec
- Sandbox Modes
- Post-install artifact detection
- Code Security
- Secure Docker Configurations
- Avoid Insecure Cryptography
- Use Secure Transport
- Prevent Server-Side Request Forgery (SSRF)
- Secure AWS Terraform Configurations
- LLM04: Prevent Data and Model Poisoning
- LLM06: Control Excessive Agency
- LLM09: Mitigate Misinformation and Hallucinations
- LLM05: Secure Output Handling
- LLM02: Prevent Sensitive Information Disclosure
- LLM07: Prevent System Prompt Leakage
- LLM10: Prevent Unbounded Consumption
- LLM08: Secure Vector and Embedding Systems
- Ponytail Help
- Part 1: Running Scans
- Agents Memory and Workflow
- AGENTS.md repository memory
- Prevent Command Injection
- Secure GitHub Actions
- Ensure Memory Safety
- Threat Model & Accepted Risks
- Validation checklist
- extract_connection_ips
- How It Works
- Prebuilt Scanner Images
- with
- LLM01: Prevent Prompt Injection
- read_import_run
- Understand Code
- Development: Recipes and Testing
- env_lock
- Pattern Operators
- size_to_bytes
- .yamllint.yaml
- Prevent Regular Expression DoS (ReDoS)
- ponytail-review/SKILL.md
- AppArmor
- Common Patterns by Vulnerability
- Configuration
- required_programs_step
- check_import
- code-injection.md
- Quick Start
- scale/package.json
- frozen_forward_tests.rs
- Seccomp
- run
- classify_requirement
- build_runner_from_env
- read_frames
- Security Policy
- Releasing gyrseek
- linux-docker-uv-test
- Usage
- reviews
- lock_routing_tests.rs
- Feedback
- ForwardMode
- 10. Insecure Cryptography
- 11. Insecure Transport
- 12. Server-Side Request Forgery
- 13. JWT Authentication
- 14. Cross-Site Request Forgery
- 15. Prototype Pollution
- 16. Unsafe Functions
- 17. Terraform AWS Security
- 18. Terraform Azure Security
- 19. Terraform GCP Security
- 1. SQL Injection
- 20. Kubernetes Security
- 21. Docker Security
- 24. Race Conditions
- 25. Code Correctness
- 26. Best Practices
- 27. Performance
- 28. Maintainability
- 2. Command Injection
- 3. Cross-Site Scripting
- 4. XML External Entity
- 5. Path Traversal
- 6. Insecure Deserialization
- 7. Code Injection
- 8. Hardcoded Secrets
- 9. Memory Safety
- authentication-jwt.md
- maintainability.md
- prototype-pollution.md
- _template.md
- unsafe-functions.md
- steps
- copilot-instructions.md
- opencode.json
- name
- jobs
- gyrseek
- test
- parse_npm_lock
- Decision Model
- on
- mirror_proxy.py
- Step 6: Validate and Test
- .remove
- Step 4: Choose Pattern Operators
- Step 5: Write Taint Rules
- steps
- steps
- Sandbox Infrastructure
- steps
- lockfile-guards.sh
- Lockfile scale fixture
- env
- with
- scale.sh
- Step 2: Create Test Cases First
- test
- Troubleshooting
- steps
- import.sh
- release.yml
- build_matrix_script_with
- extract_sensitive_file_reads
- malicious.sh
- sandbox_startup_exit_tests.rs
- InstallFailure
- parse_global_options
- redact_urls
- release
- build
- verify
- strategy
- Behavioral Detection
- on
- Prebuilt Scanner Images
- updates
- macos-build-and-test
- steps
- forward_fail_closed_tests.rs
- extends
- ProbeTrace
- scan_with_new_exec_and_failures
- load_yaml
- fs
- main.rs
- deserialize_new_package_exemptions

## God Nodes (most connected - your core abstractions)
1. `scan_packages_versions()` - 56 edges
2. `load()` - 47 edges
3. `run()` - 40 edges
4. `Code Security` - 31 edges
5. `read_import_run()` - 29 edges
6. `find_new_connections_domain_aware()` - 28 edges
7. `gyrseek()` - 27 edges
8. `extract_process_exec_signatures()` - 26 edges
9. `check_phase()` - 25 edges
10. `gyrseek` - 22 edges

## Surprising Connections (you probably didn't know these)
- `run()` --implements--> `Fail-closed policy`  [INFERRED]
  src/lib.rs → README.md
- `extract_process_exec_signatures()` --references--> `Shai-Hulud campaign`  [INFERRED]
  src/scanning.rs → README.md
- `Repository Memory` --references--> `every_post_scan_path_respects_the_opt_in()`  [EXTRACTED]
  CLAUDE.md → tests/frozen_forward_tests.rs
- `forward_confirmed_hostname()` --implements--> `FCrDNS (forward-confirmed reverse DNS)`  [INFERRED]
  src/scanning.rs → README.md
- `rewrite_args_with_pinned_versions()` --implements--> `Exact-version pinning of forwarded command`  [INFERRED]
  src/parsing.rs → README.md

## Import Cycles
- 1-file cycle: `src/lib.rs -> src/lib.rs`
- 1-file cycle: `src/sandbox.rs -> src/sandbox.rs`
- 1-file cycle: `src/scanning.rs -> src/scanning.rs`

## Hyperedges (group relationships)
- **Docker sandbox hardening layers** — docs_docker_security_sys_ptrace, docs_docker_security_seccomp, docs_docker_security_apparmor, docs_docker_security_unprivileged_payload [EXTRACTED 0.90]
- **Network anomaly domain-aware diff pipeline** — docs_architecture_domain_aware_diff, docs_architecture_fcrdns, docs_architecture_dns_interceptor, docs_architecture_allowlists [EXTRACTED 0.90]
- **Nono detection parity instrumentation** — docs_architecture_canary_trap, docs_architecture_path_shims, docs_architecture_scan_target_artifacts, docs_architecture_nono_runner [EXTRACTED 0.90]
- **Core source modules** — src_main, src_lib, src_parsing, src_scanning, src_sandbox [EXTRACTED 1.00]
- **Five behavioral anomaly checks** — readme_network_behavior_detection, readme_git_clone_behavior_detection, readme_process_execution_behavior_detection, readme_sensitive_file_detection, readme_artifact_detection [EXTRACTED 1.00]
- **Sandbox backends** — readme_docker_sandbox, readme_nono_sandbox, readme_host_sandbox [EXTRACTED 1.00]
- **Install-time behavioral signal extraction** — src_scanning_extract_connection_ips, src_scanning_extract_git_clone_signatures, src_scanning_extract_process_exec_signatures [INFERRED 0.85]
- **Scan-then-forward orchestration pipeline** — src_lib_run, src_scanning_scan_packages_versions, src_lib_forward_pinned_command [INFERRED 0.85]

## Communities (233 total, 52 thin omitted)

### Community 0 - "unescape_strace_string"
Cohesion: 0.11
Nodes (17): a_different_order_of_a_repeated_option_is_a_different_clone(), a_version_that_adds_a_risky_clone_option_is_new_behaviour(), clone_sigs(), extract_git_clone_signatures(), git_clone_argument(), git_clone_risky_long(), git_clone_signatures_name_the_repository_and_the_risky_options(), parse_execve_argvs() (+9 more)

### Community 1 - "check_phase"
Cohesion: 0.06
Nodes (36): a_dropped_file_is_compared_by_path_whatever_its_size(), a_hash_or_version_in_a_vendored_file_name_does_not_make_the_file_new(), a_new_or_different_executable_is_still_new(), a_url_allowlist_entry_does_not_cover_risky_clone_options(), AllowlistRefs, artifact_allowlist_does_not_leak_across_packages(), artifact_allowlist_matches_exact_finding_and_prefix(), artifact_key() (+28 more)

### Community 2 - "cli_burst_exit_tests.rs"
Cohesion: 0.23
Nodes (10): a_blocked_scan_installs_nothing_even_with_the_opt_in(), exits_with_code_1_and_rejects_versions_newer_than_72_hours_by_default(), exits_with_code_1_and_uses_configured_release_burst_window_hours(), exits_with_code_1_and_warning_when_release_burst_threshold_triggers(), exits_with_code_1_when_minimum_release_age_package_is_not_met(), minimum_release_age_package_runs_before_burst_threshold(), new_package_exemptions_list_format_rejected_with_hard_error(), new_package_exemptions_map_format_loaded_successfully() (+2 more)

### Community 3 - "scanning.rs"
Cohesion: 0.03
Nodes (71): DNS wire-format parser (extract_dns_map), scan_packages_versions / ScanReport, ARTIFACT_DELIMITER, burst_policy_emits_warning_when_triggered(), burst_policy_no_warning_below_threshold_or_disabled(), burst_policy_warning(), CLOUD_METADATA_IPV4, CURL (+63 more)

### Community 4 - "sandbox.rs"
Cohesion: 0.03
Nodes (55): a_log_that_was_cut_short_never_counts_as_only_a_missing_dependency(), a_name_a_module_lacks_is_not_a_missing_dependency(), APPARMOR_LOAD_ERR, ARTIFACT_INVENTORY_NODE, ARTIFACT_INVENTORY_PYTHON, build_matrix_script(), DEFAULT_MEM_LIMIT, DEFAULT_PROBE_TIMEOUT_SECS (+47 more)

### Community 5 - "Bun Execution Detection & Exemptions"
Cohesion: 0.07
Nodes (48): validate_allowlist_pkg_key, a_config_file_named_like_a_flag_is_still_the_config_value(), accepts_new_package_exemptions_empty_list_as_no_exemptions(), baseline_count_zero_falls_back_to_default_two(), clamps_min_baseline_age_hours_to_hard_floor(), DEFAULT_CONFIG_PATH, domain_allowlist_bare_tld_rejected_in_global_and_per_package_positions(), domain_allowlist_empty_value_dropped_in_global_and_per_package_positions() (+40 more)

### Community 6 - "FCrDNS Allowlist Verification"
Cohesion: 0.07
Nodes (61): ImportRun, a_candidate_that_fails_to_load_when_a_baseline_loaded_blocks(), a_candidate_that_loads_when_no_baseline_did_is_not_compared(), a_candidate_that_only_misses_a_dependency_is_warned_about_not_blocked(), a_failed_install_blocks_only_its_own_package_in_a_batch(), a_failed_load_still_compares_what_ran_before_the_failure(), a_load_that_times_out_blocks_whichever_version_it_was(), a_missing_dependency_does_not_hide_what_ran_before_it() (+53 more)

### Community 7 - "High Impact"
Cohesion: 0.06
Nodes (34): 10. Insecure Cryptography (insecure-crypto), 11. Insecure Transport (insecure-transport), 12. Server-Side Request Forgery (ssrf), 13. JWT Authentication (authentication-jwt), 14. Cross-Site Request Forgery (csrf), 15. Prototype Pollution (prototype-pollution), 16. Unsafe Functions (unsafe-functions), 17. Terraform AWS Security (terraform-aws) (+26 more)

### Community 8 - "native.sh"
Cohesion: 0.40
Nodes (3): DOCKER_CONFIG, HOME, native.sh script

### Community 9 - "NonoRunner backend"
Cohesion: 0.50
Nodes (4): CanaryTrap FIFO decoys, NonoRunner backend, PathShims, scan_target_artifacts / classify_inventory_lines

### Community 10 - "run"
Cohesion: 0.14
Nodes (16): exit_with(), GyrSeek, no_sandbox_flag_is_consumed_wherever_it_appears(), run(), shell_command_line(), take_allow_run_flag(), take_flag(), take_no_sandbox_flag() (+8 more)

### Community 11 - "Semgrep Quick Reference"
Cohesion: 0.15
Nodes (13): Basic Structure, Commands, Metadata Fields, Path Filtering, Propagators, Required Rule Fields, Semgrep Quick Reference, Source/Sink Options (+5 more)

### Community 12 - "strings"
Cohesion: 0.11
Nodes (37): a_no_argument_install_is_frozen_to_the_scanned_lockfile(), a_range_argument_is_replaced_by_the_scanned_version_on_forward(), check_ranges_against_scanned(), direct_references_and_malformed_specs_are_still_rejected_on_the_command_line(), freeze_lockfile_install(), has_only_non_registry_npm_specs(), is_lockfile_only_command(), is_non_registry_npm_spec() (+29 more)

### Community 13 - "Docker Security"
Cohesion: 0.20
Nodes (11): Backout plan, Current hardening limitations, Docker Security, Overview, Platform support matrix, Prebuilt scanner images, Regression signals, Related env vars (+3 more)

### Community 14 - "extract_process_exec_signatures"
Cohesion: 0.09
Nodes (25): a_program_that_only_looks_like_the_import_step_is_still_reported(), case_1_new_bun_is_flagged_against_clean_baseline(), case_2_existing_bun_plus_additional_invocation_is_flagged(), case_2b_changed_bun_arguments_are_flagged(), executable_basename(), extract_process_exec_captures_all_executables(), extract_process_exec_captures_bun_run_with_argv(), extract_process_exec_preserves_brackets_in_argv() (+17 more)

### Community 15 - "Code Correctness Rules"
Cohesion: 0.08
Nodes (23): Assignment in Condition, ato* Functions, Bash, C, Code Correctness Rules, Elixir: Atom Exhaustion, Go, Integer Overflow from Atoi (+15 more)

### Community 16 - "Fail-Closed Policy & Findings"
Cohesion: 0.08
Nodes (23): 10.1 LLM10 - Prevent Unbounded Consumption, 10. Unbounded Consumption, 1.1 LLM01 - Prevent Prompt Injection, 1. Prompt Injection, 2.1 LLM02 - Prevent Sensitive Information Disclosure, 2. Sensitive Information Disclosure, 3.1 LLM03 - Secure LLM Supply Chain, 3. Supply Chain (+15 more)

### Community 17 - "Network Anomaly Decision"
Cohesion: 0.21
Nodes (15): active_test_env_vars(), age_filter_includes_versions_exactly_at_cutoff(), age_filter_keeps_only_versions_older_than_cutoff(), age_filter_skips_candidates_without_publish_timestamps(), age_filter_still_respects_baseline_count_limit(), BaselineHistory, burst_count_is_not_inflated_by_created_modified(), check_override_ages() (+7 more)

### Community 18 - "scan_r"
Cohesion: 0.14
Nodes (23): a_bad_nested_include_fails_closed(), a_range_inside_a_requirements_file_is_rejected_because_it_cannot_be_pinned(), an_attached_short_r_option_on_the_command_line_is_scanned(), boolean_flags_never_swallow_the_package_after_them(), command_lines_with_missing_values_or_empty_arguments_do_not_panic(), every_file_the_scan_reads_is_tracked(), every_include_spelling_is_followed(), flag_values_are_not_mistaken_for_packages() (+15 more)

### Community 19 - "SandboxRunner"
Cohesion: 0.14
Nodes (15): LazyRunner, NoopRunner, report_bundled_lockfile_entries(), report_local_lockfile_entries(), scan_many_with_cache(), scan_targets(), scan_with_cache(), ScanTimer (+7 more)

### Community 20 - "npm/package.json"
Cohesion: 0.15
Nodes (14): author, dependencies, lodash@^4.18.1, typescript@^6.0.3, description, lodash, typescript, license (+6 more)

### Community 21 - "index_settings.rs"
Cohesion: 0.09
Nodes (48): a_trusted_host_is_let_through_and_the_message_names_the_setting_and_host_only(), ancestors(), args(), check(), expand_vars(), host_of(), host_of_value(), hosts_are_read_from_ipv6_literals_and_scheme_less_values() (+40 more)

### Community 22 - "runtime_image.rs"
Cohesion: 0.06
Nodes (60): a_v_inside_a_prerelease_name_is_kept_and_only_a_leading_v_is_removed(), an_empty_blank_or_unreadable_version_file_is_skipped_not_fatal(), choice(), config_value_wins_over_project_files(), config_values_are_normalised_and_validated(), DEFAULT_NODE, DEFAULT_PYTHON, dir_with() (+52 more)

### Community 23 - "filter_domain_allowlisted_new_connections_with"
Cohesion: 0.12
Nodes (15): domain_allowlist_does_not_filter_when_lookup_fails(), domain_allowlist_filters_resolved_domains_before_blocking(), domain_allowlist_normalization_matches_case_whitespace_and_trailing_dot(), domain_is_allowlisted(), fcrdns_accepts_hostname_that_forward_resolves_back_to_ip(), fcrdns_rejects_spoofed_ptr_that_does_not_forward_confirm(), fcrdns_rejects_when_no_ptr_record(), filter_domain_allowlisted_new_connections_with() (+7 more)

### Community 24 - "with"
Cohesion: 0.07
Nodes (26): jobs, scorecard, name, on, push, schedule, workflow_dispatch, permissions (+18 more)

### Community 25 - "rewrite_args_with_pinned_versions"
Cohesion: 0.18
Nodes (19): rewrite_args_with_pinned_versions, Exact-version pinning of forwarded command, args(), does_not_pin_npm_package_with_latest_sentinel(), does_not_pin_pip_package_with_latest_sentinel(), does_not_pin_unrelated_packages(), does_not_repin_npm_package_that_already_has_a_version(), empty_pins_is_a_noop() (+11 more)

### Community 26 - "Custom scanner images"
Cohesion: 0.20
Nodes (10): Checking an image before you rely on it, Custom scanner images, Pin it by digest, Platform support matrix, Python and Node version for the sandbox, Sandbox Modes, Sandbox Modes and Scanner Images, Scanner image configuration (+2 more)

### Community 27 - "Critical Impact"
Cohesion: 0.12
Nodes (16): 10. Unbounded Consumption (unbounded-consumption), 1. Prompt Injection (prompt-injection), 2. Sensitive Information Disclosure (sensitive-disclosure), 3. Supply Chain (supply-chain), 4. Data and Model Poisoning (data-poisoning), 5. Improper Output Handling (output-handling), 6. Excessive Agency (excessive-agency), 7. System Prompt Leakage (system-prompt-leakage) (+8 more)

### Community 28 - "parsing.rs"
Cohesion: 0.06
Nodes (47): BUNDLED_ENTRIES, every_uncomparable_spec_kind_is_refused_and_named(), freeze_uv_sync(), INPUTS, LOCAL_ENTRIES, LOCKFILE_ONLY_FLAGS, MAX_REQUIREMENTS_DEPTH, npm_add_is_not_treated_as_supported_command() (+39 more)

### Community 29 - "index_redirect_tests.rs"
Cohesion: 0.30
Nodes (13): a_command_with_only_non_registry_specs_is_checked_too(), a_flag_that_points_pip_at_another_index_is_refused_and_a_trusted_host_is_let_through(), an_npmrc_registry_is_refused_for_npm_and_pnpm_until_its_host_is_trusted(), assert_refused(), bad_trusted_index_hosts_entries_are_ignored_with_a_warning(), environment_variables_and_config_files_are_refused_too(), EVIL, EXEMPT_SIX (+5 more)

### Community 30 - "new_package_exemptions"
Cohesion: 0.20
Nodes (9): new_package_exemptions, dunder-proto, es-define-property, get-proto, math-intrinsics, side-channel-list, side-channel-map, unpipe (+1 more)

### Community 31 - "redirects.sh"
Cohesion: 0.34
Nodes (18): DOCKER_CONFIG, expect_mirror_used(), expect_refused(), expect_refused_host(), expect_tampered_hash_refused(), fail(), gyrseek(), HOME (+10 more)

### Community 32 - "gyrseek"
Cohesion: 0.17
Nodes (11): Behavior Reference, gyrseek, Introduction, Just Recipes, License, Package Related Supply Chain Attack Detection Coverage, Project Layout & Docs, Supported Commands (+3 more)

### Community 33 - "Prevent Insecure Deserialization"
Cohesion: 0.13
Nodes (14): BinaryFormatter Deserialization, General Prevention Guidelines, Language: C#, Language: Java, Language: JavaScript / TypeScript, Language: PHP, Language: Python, Language: Ruby (+6 more)

### Community 34 - "Semgrep Skill"
Cohesion: 0.13
Nodes (14): Acknowledgments, Capabilities, Creating Custom Rules, Example Prompts, For End Users, Quick Reference, Resources, Rule Creation Workflow (+6 more)

### Community 35 - "npm_lockfile_tests.rs"
Cohesion: 0.19
Nodes (23): a_flag_that_turns_the_lockfile_off_is_refused_before_anything_is_scanned(), a_lockfile_entry_that_is_not_from_the_npm_registry_fails_closed(), an_exempt_package_lets_an_old_v1_lockfile_with_a_git_source_be_scanned(), both_npm_lockfiles_are_scanned_because_npm_versions_pick_different_ones(), bundled_dependencies_are_explained_and_only_when_there_are_some(), dist_tags_and_aliases_on_the_command_line_still_exit_1(), empty_or_unparseable_lockfiles_fail_closed_instead_of_scanning_nothing(), flags_around_exact_specs_do_not_change_what_is_scanned() (+15 more)

### Community 36 - "env"
Cohesion: 0.22
Nodes (9): BIN_DIR, GYRSEEK_DOCKER_APPARMOR_PROFILE, GYRSEEK_NPM_SCANNER_IMAGE, GYRSEEK_NPM_SCANNER_PREBUILT, GYRSEEK_PY_SCANNER_IMAGE, GYRSEEK_PY_SCANNER_PREBUILT, GYRSEEK_REQUIRE_NPM, INSTALLED (+1 more)

### Community 37 - "Code Security Skill"
Cohesion: 0.14
Nodes (13): Acknowledgments, Categories (28 Total), Code Security Skill, Creating a New Rule, Critical Impact, For Contributors, For End Users, High Impact (+5 more)

### Community 38 - "Prevent Path Traversal"
Cohesion: 0.14
Nodes (13): File Inclusion (LFI/RFI), filepath.Clean Misuse, HttpServlet Path Traversal, Language: Go, Language: Java, Language: JavaScript/Node.js, Language: PHP, Language: Python (+5 more)

### Community 39 - "Prevent Cross-Site Scripting (XSS)"
Cohesion: 0.14
Nodes (13): Browser DOM Manipulation, Direct ResponseWriter Write, Django HttpResponse, Echo with Request Data, Flask Unsanitized Response, General Prevention Guidelines, Language: Go, Language: Java (+5 more)

### Community 40 - "LLM Security Skill"
Cohesion: 0.14
Nodes (13): Acknowledgments, Categories (10 Total), Creating a New Rule, Critical Impact, For Contributors, For End Users, High Impact, Impact Levels (+5 more)

### Community 41 - "Configuration"
Cohesion: 0.40
Nodes (5): CLI Arguments, Config keys, Config loading behavior, Configuration, Example config

### Community 42 - "select_effective_baselines"
Cohesion: 0.12
Nodes (17): baseline_count_limits_fetched_baselines_without_overrides(), baseline_count_zero_does_not_fail_closed(), baseline_count_zero_returns_no_effective_baselines(), baseline_count_zero_with_override_equal_to_current_returns_empty(), BaselineOverrides, both_override_slots_none_falls_through_to_fetched_baselines(), both_overrides_equal_to_current_skipped_and_filled_from_fetched(), duplicate_override_versions_are_deduped_and_truncated() (+9 more)

### Community 43 - "lock_verify.rs"
Cohesion: 0.15
Nodes (38): a_lock_entry_without_a_hash_is_refused(), a_locked_hash_the_registry_does_not_publish_is_refused(), a_pylock_entry_without_a_version_is_read_from_its_file_names_or_as_latest(), a_python_file_without_a_hash_is_refused(), a_requirements_hash_the_registry_does_not_publish_is_refused_without_a_mirror_too(), a_requirements_line_without_a_hash_is_refused_only_with_a_trusted_mirror(), add_py_file(), an_old_sha1_integrity_matches_the_registry_shasum() (+30 more)

### Community 44 - "General Best Practices for Avoiding Race Conditions"
Cohesion: 0.15
Nodes (11): General Best Practices for Avoiding Race Conditions, Hardcoded /tmp Path, Insecure Temporary File Creation, Insecure Temporary File Creation, Language: Go, Language: OCaml, Language: Python, Language-Specific Secure Alternatives (+3 more)

### Community 45 - "Semgrep Rule Creation Workflow"
Cohesion: 0.17
Nodes (12): Common Fixes, Common Redundancies to Remove, Example: Complete Taint Rule, Optimization Checklist, Semgrep Pattern Equivalences, Semgrep Rule Creation Workflow, Step 1: Analyze the Problem, Step 3: Analyze AST Structure (+4 more)

### Community 46 - "collect_probe_traces"
Cohesion: 0.29
Nodes (15): a_blank_trace_fails_closed_with_the_strace_error(), a_blank_trace_fails_the_batch_because_strace_does_not_work(), a_probe_that_filled_the_trace_tmpfs_is_blocked_alone(), a_probe_with_no_trace_file_is_left_out_and_named_and_nothing_is_re_run(), a_timed_out_probe_is_omitted_and_never_re_run(), an_exit_code_file_marks_only_that_probe_as_a_failed_install(), collect_probe_traces(), collects_each_probes_trace_in_order_and_appends_the_artifact_inventory() (+7 more)

### Community 47 - "load_policy_config"
Cohesion: 0.11
Nodes (24): AllowlistEntry, Global, PerPackage, BaselineOverrideConfig, GyrseekConfig, load_policy_config(), missing_default_config_returns_empty_allowlist(), missing_explicit_config_fails_closed() (+16 more)

### Community 48 - "build_docker_run_args"
Cohesion: 0.13
Nodes (16): a_missing_or_failing_interpreter_stops_the_script_instead_of_leaving_an_empty_inventory(), a_scanner_image_without_a_working_interpreter_fails_the_scan_with_a_message(), an_install_can_run_a_binary_from_work_and_extract_a_large_wheel_into_tmp(), artifact_scan_steps_inventory_all_files(), artifact_scan_steps_output_to_correct_log(), build_artifact_scan_steps(), build_docker_run_args(), docker_args_adds_seccomp_profile_by_default() (+8 more)

### Community 49 - "deb_metadata"
Cohesion: 0.40
Nodes (4): deb_metadata(), every_packaged_asset_exists(), manifest_path(), the_maintainer_is_a_real_publishable_address()

### Community 50 - "Process-Execution Behavior Detection"
Cohesion: 0.15
Nodes (14): extract_process_exec_signatures, NonoRunner, Direct git clone runtime interception, Behavioral diff against baseline versions, Canary trap FIFO decoys, Common Attack Patterns Caught, Git Clone Behavior Detection, How it works (+6 more)

### Community 51 - "Prevent XML External Entity (XXE) Injection"
Cohesion: 0.17
Nodes (11): DocumentBuilderFactory - Disallow DOCTYPE Declaration, Language: C\#, Language: Go, Language: Java, Language: JavaScript, Language: Python, libxml2 - External Entities Enabled, libxmljs - noent Option Enabled (+3 more)

### Community 52 - "Part 2: Creating Custom Rules"
Cohesion: 0.17
Nodes (12): Anti-Patterns to Avoid, Approach Selection, Command Reference, Detailed References, Part 2: Creating Custom Rules, Pattern Syntax Quick Reference, Quick Start: Pattern Matching, Quick Start: Taint Mode (+4 more)

### Community 53 - ".new"
Cohesion: 0.29
Nodes (10): ignores_non_install_commands(), parses_npm_install_as_latest_when_unpinned(), parses_npm_install_with_pinned_version(), parses_pnpm_add_as_latest_when_unpinned(), parses_pnpm_add_with_pinned_version(), parses_poetry_update_as_latest_when_unpinned(), parses_uv_add_as_latest_when_unpinned(), parses_uv_pip_install_with_pinned_version() (+2 more)

### Community 54 - "Architecture"
Cohesion: 0.24
Nodes (10): Architecture, CI/CD Pipeline Architecture, Core Components, Current Limitations, Docker Sandbox Security, Fail-Closed Policy, Goal, gyrseek command-wrapper CLI (+2 more)

### Community 55 - "Roadmap"
Cohesion: 0.18
Nodes (11): External CodeRabbit review migration, Completed, Detection & Analysis, Hardening & Infrastructure, Hardening & Infrastructure, Long Term, Mid Term, Near Term (+3 more)

### Community 56 - "LockSource"
Cohesion: 0.18
Nodes (25): pylock_entry_version(), lock_url_source(), LockSource, Local, LocalRoot, Registry, Remote, normalize_python_name() (+17 more)

### Community 57 - "pnpm/package.json"
Cohesion: 0.24
Nodes (9): dependencies, lodash@^4.18.1, typescript@^5.9.3, lodash, typescript, name, private, type (+1 more)

### Community 58 - "gyrseek-action"
Cohesion: 0.20
Nodes (10): GYRSEEK_VERSION, env, name, runs-on, strategy, timeout-minutes, gyrseek-action, runner (+2 more)

### Community 59 - "Code Best Practices"
Cohesion: 0.18
Nodes (10): Avoid Deprecated Libraries, Code Best Practices, Cookie Security Flags, File Handling - Always Close Files, Load Modules at Top Level, Network Requests Need Timeouts, Remove Debug Statements, Secure Temporary File Creation (+2 more)

### Community 60 - "terraform-gcp.md"
Cohesion: 0.18
Nodes (10): Cloud Run, Cloud Build, Dataproc, and Vertex AI, Cloud SQL, Google Cloud Storage (GCS), Google Compute Engine and Firewall, Google Kubernetes Engine (GKE), IAM, VPC, and Networking, KMS, Redis, BigQuery, and Pub/Sub, References (+2 more)

### Community 61 - "Categories"
Cohesion: 0.18
Nodes (10): Categories, Code Security Guidelines, Critical Impact, High Impact, How to Use This Skill, Infrastructure, Language-Specific Priority Rules, Medium/Low Impact (+2 more)

### Community 62 - "LLM Security Guidelines (OWASP Top 10 for LLM 2025)"
Cohesion: 0.18
Nodes (10): Categories, Critical Impact, High Impact, How to Use This Skill, Key Principles, LLM Security Guidelines (OWASP Top 10 for LLM 2025), Quick Reference, References (+2 more)

### Community 63 - "classify_inventory_lines"
Cohesion: 0.10
Nodes (20): a_file_outside_work_is_a_dropped_file_and_one_inside_is_not(), artifact_delimiter_pipe_in_path_is_not_injected(), artifact_findings_empty_for_clean_install(), classify_inventory_benign_pth(), classify_inventory_binary_elf(), classify_inventory_empty_input(), classify_inventory_large_file(), classify_inventory_lines() (+12 more)

### Community 64 - "Network Behavior Detection"
Cohesion: 0.22
Nodes (10): find_new_connections_domain_aware, HARD_MINIMUM_AGE_HOURS gate, Allowlists (ip, domain, git clone, artifact, sensitive file, process exec), YAML policy config (gyrseek.yaml), Domain-aware IP diff, FCrDNS (forward-confirmed reverse DNS), internal_package_exemptions, Network Behavior Detection (+2 more)

### Community 65 - "Prevent Cross-Site Request Forgery"
Cohesion: 0.20
Nodes (9): CSRF Disabled, CSRF Exempt Decorator, Language: Java / Spring, Language: JavaScript / Express, Language: Python / Django, Language: Ruby / Rails, Missing CSRF Middleware, Missing CSRF Protection (+1 more)

### Community 66 - "Secure Kubernetes Configurations"
Cohesion: 0.20
Nodes (9): Docker Socket Exposure, Host IPC Namespace, Host Network Namespace, Host PID Namespace, Privilege Escalation, Privileged Containers, Run as Non-Root, Secrets in Config Files (+1 more)

### Community 67 - "Secure Azure Terraform Configurations"
Cohesion: 0.20
Nodes (9): AKS Security, App Service Security, Database Security, IAM - Custom Roles, Key Vault Security, Public Network Access and Network Isolation, Secure Azure Terraform Configurations, Storage Account Security (+1 more)

### Community 68 - "Interrogation"
Cohesion: 0.20
Nodes (9): Activation, Answer Handling, Boundaries, Branch Resolution, Depth Control, Interrogation, Termination, The Method (+1 more)

### Community 69 - "semgrep/SKILL.md"
Cohesion: 0.20
Nodes (7): CI/CD Integration, GitHub Actions, Installation (CLI), MCP Tools Available, Resources, Semgrep Static Analysis, When to Use Semgrep

### Community 70 - "DOCKER_SECURITY.md"
Cohesion: 0.23
Nodes (3): Behavior Reference, Scanning a whole lockfile, Package Related Supply Chain Attack Detection Coverage

### Community 71 - "Python"
Cohesion: 0.22
Nodes (8): Avoid Unnecessary Operations in Loops, Django - Access Foreign Keys Directly, JavaScript/TypeScript, Performance Best Practices, Python, React - Define Styled Components at Module Level, SQLAlchemy - Batch Database Operations, SQLAlchemy - Use count() Instead of len(all())

### Community 72 - "Prevent SQL Injection"
Cohesion: 0.22
Nodes (8): C# (SqlCommand), Go (database/sql), Java (JDBC), JavaScript/Node.js (pg), Key Prevention Rules, Prevent SQL Injection, Python (psycopg2), Ruby (pg gem)

### Community 73 - "LLM03: Secure LLM Supply Chain"
Cohesion: 0.22
Nodes (8): Dependency Management, Key Prevention Rules, LLM03: Secure LLM Supply Chain, LoRA Adapter Security, ML Bill of Materials (ML-BOM), Model Verification, Safe Model Loading (Avoid Pickle Exploits), Vendor and Data Source Vetting

### Community 74 - "Ponytail"
Cohesion: 0.22
Nodes (8): Boundaries, Intensity, Output, Persistence, Ponytail, Rules, The ladder, When NOT to be lazy

### Community 75 - "classify_npm_spec"
Cohesion: 0.22
Nodes (11): classify_npm_spec(), is_valid_npm_name(), npm_cli_specs_exact_ranges_tags_and_names(), npm_v_prefixes_are_versions_but_a_lone_v_is_a_dist_tag(), NpmSpec, Exact, Range, parse_npm_spec() (+3 more)

### Community 76 - "Sandbox Modes"
Cohesion: 0.25
Nodes (8): Default-deny seccomp architecture, Docker sandbox, Host mode (reduced safety), nono configuration, Platform support matrix, Sandbox Modes, Scanner image configuration, Seccomp and AppArmor profiles

### Community 78 - "Post-install artifact detection"
Cohesion: 0.25
Nodes (8): build_artifact_scan_steps, Enhanced generated-file comparison, Post-install interpreter trigger, Post-install artifact detection, Supply chain attack detection coverage table, classify_inventory_lines, Deferred Python execution gap, Shai-Hulud campaign

### Community 79 - "Code Security"
Cohesion: 0.25
Nodes (7): 22.1 Secure GitHub Actions, 22. GitHub Actions Security, 23.1 Prevent Regular Expression DoS, 23. Regular Expression DoS, Abstract, Code Security, Table of Contents

### Community 80 - "Secure Docker Configurations"
Cohesion: 0.25
Nodes (7): Arbitrary Container Run (Python Docker SDK), Exposing Docker Socket, Missing Image Version, Privileged Mode (Docker Compose), Running as Root, Secure Docker Configurations, Using Latest Tag

### Community 81 - "Avoid Insecure Cryptography"
Cohesion: 0.25
Nodes (7): Avoid Insecure Cryptography, Best Practices, Go, Java, JavaScript, Python, Remediation Summary

### Community 82 - "Use Secure Transport"
Cohesion: 0.25
Nodes (7): Language: Go, Language: Java, Language: JavaScript/Node.js, Language: Python, References, Summary of CWEs, Use Secure Transport

### Community 83 - "Prevent Server-Side Request Forgery (SSRF)"
Cohesion: 0.25
Nodes (7): Language: Go, Language: Java, Language: JavaScript / Node.js, Language: PHP, Language: Python, Language: Ruby, Prevent Server-Side Request Forgery (SSRF)

### Community 84 - "Secure AWS Terraform Configurations"
Cohesion: 0.25
Nodes (7): Credentials, IAM Overly Permissive Policies, Key Management, Network Security, S3 Encryption, Secure AWS Terraform Configurations, Unencrypted Storage

### Community 85 - "LLM04: Prevent Data and Model Poisoning"
Cohesion: 0.25
Nodes (7): Anomaly Detection During Training, Data Version Control, Detecting Poisoned Examples, Key Prevention Rules, LLM04: Prevent Data and Model Poisoning, Sandboxed Data Processing, Training Data Validation

### Community 86 - "LLM06: Control Excessive Agency"
Cohesion: 0.25
Nodes (7): Human-in-the-Loop for High-Impact Actions, Implementing Least Privilege, Key Prevention Rules, LLM06: Control Excessive Agency, Minimizing Tool/Extension Functionality, Monitoring and Audit Logging, Rate Limiting and Quotas

### Community 87 - "LLM09: Mitigate Misinformation and Hallucinations"
Cohesion: 0.25
Nodes (7): Confidence Scoring and Disclaimers, Fact Verification Pipeline, Key Prevention Rules, LLM09: Mitigate Misinformation and Hallucinations, Output Validation for Critical Domains, Retrieval-Augmented Generation (RAG), User Education and Transparency

### Community 88 - "LLM05: Secure Output Handling"
Cohesion: 0.25
Nodes (7): Content Security Policy for LLM Applications, Key Prevention Rules, LLM05: Secure Output Handling, Preventing Command Injection from LLM Output, Preventing SQL Injection from LLM Output, Preventing SSRF from LLM Output, Preventing XSS from LLM Output

### Community 89 - "LLM02: Prevent Sensitive Information Disclosure"
Cohesion: 0.25
Nodes (7): Access Control for RAG Systems, Data Sanitization Before Training/Fine-tuning, Key Prevention Rules, LLM02: Prevent Sensitive Information Disclosure, Output Filtering for Sensitive Data, System Prompt Security, User Education and Consent

### Community 90 - "LLM07: Prevent System Prompt Leakage"
Cohesion: 0.25
Nodes (7): Defense in Depth: External Guardrails, Input Filtering for Extraction Attempts, Key Prevention Rules, LLM07: Prevent System Prompt Leakage, Monitoring and Alerting, Never Store Secrets in System Prompts, Separating Sensitive Logic from Prompts

### Community 91 - "LLM10: Prevent Unbounded Consumption"
Cohesion: 0.25
Nodes (7): Cost Control and Budget Limits, Input Validation and Size Limits, Key Prevention Rules, LLM10: Prevent Unbounded Consumption, Model Theft Prevention, Rate Limiting, Resource Monitoring and Alerting

### Community 92 - "LLM08: Secure Vector and Embedding Systems"
Cohesion: 0.25
Nodes (7): Data Validation Before Embedding, Key Prevention Rules, LLM08: Secure Vector and Embedding Systems, Monitoring and Audit Logging, Multi-Tenant Data Isolation, Permission-Aware Vector Retrieval, Preventing Embedding Inversion Attacks

### Community 93 - "Ponytail Help"
Cohesion: 0.25
Nodes (7): Configure Default Mode, Deactivate, Levels, More, Ponytail Help, Skills, Update

### Community 94 - "Part 1: Running Scans"
Cohesion: 0.25
Nodes (8): Configuration, Output Formats, Part 1: Running Scans, Quick Scan, Scan Specific Paths, .semgrepignore, Suppress False Positives, Using Rulesets

### Community 95 - "Agents Memory and Workflow"
Cohesion: 0.25
Nodes (8): Agent Portability Symlinks, Agents Memory and Workflow, graphify, Mandatory Post-Change Policy, Mandatory Pre-Session Setup, Purpose, Quick Post-Change Checklist, Repository Memory

### Community 96 - "AGENTS.md repository memory"
Cohesion: 0.29
Nodes (7): AGENTS.md repository memory, CI workflow (ci.yml), Findings docs (open, fixed, wont-fix), graphify workflow rules, Mandatory post-change policy, Agent skills (ponytail, interrogation, code-security), Test strategy (inline tests plus binary-spawning integration tests)

### Community 97 - "Prevent Command Injection"
Cohesion: 0.29
Nodes (6): Language: Go, Language: Java, Language: JavaScript / Node.js, Language: Python, Language: Ruby, Prevent Command Injection

### Community 98 - "Secure GitHub Actions"
Cohesion: 0.29
Nodes (6): Key Security Risks, Pull Request Target Code Checkout (CWE-913), Run Shell Injection (CWE-78), Secure GitHub Actions, Third-Party Action Not Pinned to Commit SHA (CWE-1357), Workflow Run Target Code Checkout (CWE-913)

### Community 99 - "Ensure Memory Safety"
Cohesion: 0.29
Nodes (6): Buffer Overflow (CWE-119, CWE-120), Double Free (CWE-415), Ensure Memory Safety, Format String Vulnerabilities (CWE-134), Prevention Best Practices, Use After Free (CWE-416)

### Community 100 - "Threat Model & Accepted Risks"
Cohesion: 0.33
Nodes (6): 1. External AI Code Review, 2. Sandbox Syscall Permissiveness, 3. CI/CD Architecture Trade-offs, 4. DNS Exfiltration Boundaries, CI/CD Pipeline Architecture (ci.yml, CodeRabbit), Threat Model & Accepted Risks

### Community 101 - "Validation checklist"
Cohesion: 0.29
Nodes (7): Step 1: Baseline sanity (no custom seccomp/apparmor), Step 2: Validate seccomp profile syntax, Step 3: Smoke test ptrace with network access, Step 4: Run gyrseek e2e with seccomp, Step 5: AppArmor validation (Linux hosts), Step 5a: Troubleshooting, Validation checklist

### Community 102 - "extract_connection_ips"
Cohesion: 0.10
Nodes (21): extract_connection_ips(), extract_connection_ips_captures_ipv4(), extract_connection_ips_captures_ipv6_inet_pton(), extract_connection_ips_collapses_ipv4_mapped_ipv6(), extract_connection_ips_drops_loopback_link_local_and_private(), extract_connection_ips_handles_mixed_v4_and_v6(), extract_connection_ips_keeps_cloud_metadata_endpoint(), extract_connection_ips_keeps_public_ipv4_mapped_ipv6_as_ipv4() (+13 more)

### Community 103 - "How It Works"
Cohesion: 0.40
Nodes (5): How It Works, How it works, Post-Install Artifact Behavior Detection, Sensitive File Access Behavior Detection, Why Baseline Diffing is Essential Here

### Community 104 - "Prebuilt Scanner Images"
Cohesion: 0.29
Nodes (7): Prebuilt scanner images as default, 1) Build the scanner images, 2) Use a prebuilt image, 3) Enable prebuilt mode globally (optional), 4) Verify images are usable, 5) Use pinned image digests (recommended for reproducibility), Prebuilt Scanner Images

### Community 106 - "with"
Cohesion: 0.22
Nodes (9): with, dockerfile, egress-policy, just-version, persist-credentials, python-version, recursive, token (+1 more)

### Community 107 - "LLM01: Prevent Prompt Injection"
Cohesion: 0.33
Nodes (5): Direct Prompt Injection Prevention, Indirect Prompt Injection Prevention (RAG Systems), Key Prevention Rules, LLM01: Prevent Prompt Injection, Output Filtering

### Community 108 - "read_import_run"
Cohesion: 0.12
Nodes (31): a_blank_import_trace_is_a_failed_import_not_a_clean_one(), a_blank_import_trace_is_not_made_clean_by_a_new_file(), a_clean_import_is_never_missing_a_dependency(), a_clean_import_keeps_its_trace_and_only_the_files_it_created(), a_fixture_refuses_text_it_cannot_quote(), a_fixture_writes_exactly_the_files_it_is_given(), a_module_the_package_leaves_in_work_does_not_run_in_the_root_inventory(), a_node_dependency_the_package_never_requires_is_loaded_too() (+23 more)

### Community 109 - "Understand Code"
Cohesion: 0.33
Nodes (5): Approach, Checklist, Goal, Understand Code, Verification

### Community 110 - "Development: Recipes and Testing"
Cohesion: 0.67
Nodes (3): Development: Recipes and Testing, Just Recipes, Testing

### Community 111 - "env_lock"
Cohesion: 0.29
Nodes (3): active_test_env_vars_none_set_returns_empty(), env_lock(), EnvVarGuard

### Community 112 - "Pattern Operators"
Cohesion: 0.29
Nodes (7): Basic Matching, Deep Matching, Metavariable Filters, Metavariables, Negation, Pattern Operators, Scope Operators

### Community 113 - "size_to_bytes"
Cohesion: 0.19
Nodes (13): a_byte_suffix_is_not_an_acceptable_configured_size(), an_unparsable_size_leaves_the_trace_limit_alone(), an_unusable_memory_limit_falls_back_with_a_warning_instead_of_reaching_docker(), cap_trace_limit_to_memory(), is_valid_size(), sandbox_max_processes(), sandbox_mem_limit(), sandbox_trace_limit() (+5 more)

### Community 114 - ".yamllint.yaml"
Cohesion: 0.33
Nodes (5): extends, ignore, level, rules, line-length

### Community 115 - "Prevent Regular Expression DoS (ReDoS)"
Cohesion: 0.40
Nodes (4): General Mitigation Strategies, Language: JavaScript / TypeScript, Language: Python, Prevent Regular Expression DoS (ReDoS)

### Community 116 - "ponytail-review/SKILL.md"
Cohesion: 0.40
Nodes (4): Boundaries, Examples, Format, Scoring

### Community 117 - "AppArmor"
Cohesion: 0.25
Nodes (8): Allowed operations, AppArmor, Configuration, Platform note, Recommendation, Requirements, Setup, Status output

### Community 118 - "Common Patterns by Vulnerability"
Cohesion: 0.29
Nodes (7): Command Injection, Common Patterns by Vulnerability, Dangerous Functions (Pattern Matching), Hardcoded Secrets (Pattern Matching), Path Traversal, SQL Injection, XSS

### Community 120 - "Configuration"
Cohesion: 0.40
Nodes (5): CLI Arguments, Config keys, Config loading behavior, Configuration, Example config

### Community 121 - "required_programs_step"
Cohesion: 0.24
Nodes (10): a_scanner_image_that_cannot_create_the_unprivileged_user_fails_the_batch(), probe_installer(), required_programs_step(), scanner_image_var(), scanner_user_setup_steps(), the_program_check_does_not_ask_for_a_manager_the_probes_never_run(), the_program_check_is_single_quote_free_so_the_shell_can_wrap_it(), the_program_check_names_the_image_variable_of_that_manager() (+2 more)

### Community 122 - "check_import"
Cohesion: 0.10
Nodes (17): add_block_reason(), check_import(), compare_version_strings(), FailingInstallRunner, failure_tails(), ImportingRunner, ImportSignals, is_npm_family_manager() (+9 more)

### Community 123 - "code-injection.md"
Cohesion: 0.50
Nodes (3): Key Prevention Patterns, Prevent Code Injection, References

### Community 125 - "Quick Start"
Cohesion: 0.50
Nodes (4): 1. Prerequisites, 2. Build, 3. Run your first scan, Quick Start

### Community 126 - "scale/package.json"
Cohesion: 0.27
Nodes (9): axios, express, dependencies, axios@^1.7.0, express@^4.21.0, lodash@^4.17.21, lodash, name (+1 more)

### Community 127 - "frozen_forward_tests.rs"
Cohesion: 0.23
Nodes (20): a_passthrough_runs_nothing_without_the_opt_in(), an_uncomparable_target_is_refused_with_or_without_the_opt_in(), every_post_scan_path_respects_the_opt_in(), every_printed_command_survives_a_shell(), npm_install_is_forwarded_as_npm_ci(), only_what_was_checked_is_installed_and_only_when_asked(), pnpm_install_is_forwarded_with_frozen_lockfile(), POETRY_LOCK (+12 more)

### Community 128 - "Seccomp"
Cohesion: 0.40
Nodes (5): Configuration, Platform note, Profile behavior, Seccomp, Status output

### Community 129 - "run"
Cohesion: 0.22
Nodes (17): a_missing_requirements_file_fails_closed_for_every_spelling(), a_range_inside_a_requirements_file_still_exits_1(), an_attached_r_option_and_unpinned_file_lines_are_not_missed(), an_empty_requirements_file_fails_closed_instead_of_scanning_nothing(), direct_references_are_not_scanned_as_if_they_were_registry_packages(), install_with_no_package_names_fails_closed(), packages_in_an_included_requirements_file_are_scanned(), poetry_add_scans_every_named_package() (+9 more)

### Community 131 - "classify_requirement"
Cohesion: 0.12
Nodes (19): classify_requirement(), direct_references_and_urls_are_rejected(), exact(), exact_requirements_are_accepted_in_every_form(), is_plain_version(), malformed_requirements_fail_closed_instead_of_being_guessed(), non_requirement_lines_are_skipped(), parse_exact_requirement() (+11 more)

### Community 132 - "build_runner_from_env"
Cohesion: 0.15
Nodes (14): announce_apparmor_status(), announce_seccomp_status(), apparmor_disabled_wont_call_apparmor_parser(), apparmor_env_var_default_false(), build_runner_from_env(), docker_apparmor_enabled_from_env(), docker_apparmor_profile_name(), docker_daemon_error_message() (+6 more)

### Community 133 - "read_frames"
Cohesion: 0.19
Nodes (13): a_frame_that_cannot_be_trusted_is_an_error_not_a_partial_trace(), base64_decode(), base64_decoding_matches_the_standard_alphabet_and_rejects_anything_else(), frame(), frames_from_the_container_become_files_and_everything_else_is_ignored(), is_probe_file_name(), LineRead, End (+5 more)

### Community 134 - "Security Policy"
Cohesion: 0.40
Nodes (5): No warranty, Reporting a vulnerability in gyrseek, Scope, Security Policy, Supported versions

### Community 135 - "Releasing gyrseek"
Cohesion: 0.22
Nodes (9): 1. Prepare the change, 2. Check it locally, 3. Open the pull request, 4. Review, then merge, 5. Tag and publish, 6. Verify the release, 7. Follow-ups, in this order, Releasing gyrseek (+1 more)

### Community 137 - "linux-docker-uv-test"
Cohesion: 0.40
Nodes (5): linux-docker-uv-test, name, runs-on, steps, timeout-minutes

### Community 138 - "Usage"
Cohesion: 0.50
Nodes (4): npm examples, pnpm examples, Python examples, Usage

### Community 140 - "lock_routing_tests.rs"
Cohesion: 0.23
Nodes (10): gyrseek(), bare_uv_lock_is_routed_to_lockfile_scan(), pnpm_install_is_routed_to_package_scan(), poetry_lock_is_routed_to_lockfile_scan(), pylock_entries_from_another_source_fail_closed_unless_exempt(), python_lockfile_entries_from_another_index_fail_closed_unless_exempt(), run_in(), uv_venv_stays_unscanned_passthrough() (+2 more)

### Community 142 - "ForwardMode"
Cohesion: 0.67
Nodes (3): ForwardMode, Original, Pinned

### Community 174 - "steps"
Cohesion: 0.40
Nodes (5): linux-docker-apparmor-seccomp-poetry-test, name, runs-on, steps, timeout-minutes

### Community 178 - "name"
Cohesion: 0.15
Nodes (18): steps, steps, linux-docker-apparmor-seccomp-npm-test, linux-docker-seccomp-uv-test, name, runs-on, steps, timeout-minutes (+10 more)

### Community 181 - "jobs"
Cohesion: 0.12
Nodes (16): name, permissions, runs-on, timeout-minutes, concurrency, cancel-in-progress, group, env (+8 more)

### Community 184 - "parse_npm_lock"
Cohesion: 0.09
Nodes (42): a_download_must_be_the_file_of_the_package_it_is_listed_under(), a_local_artifact_stays_excluded_when_the_entry_names_an_index(), a_pylock_entry_without_a_version_takes_it_from_its_files(), bundled_dependencies_are_named_with_the_package_that_carries_them(), every_parser_names_the_local_entries_it_leaves_out(), exempt(), internal_package_exemptions_let_a_private_registry_package_through(), local_lockfile_entries() (+34 more)

### Community 185 - "Decision Model"
Cohesion: 0.29
Nodes (7): Policy allowlists (global and per-package), Config-loading helpers (parse_list_map, validate_allowlist_pkg_key, option_zero_to_none), Decision Model, DNS interceptor (extract_dns_map, parse_dns_response, decode_dns_name), Domain-aware IP diff (find_new_connections_domain_aware), FCrDNS (forward_confirmed_hostname), Process-execution signature diffing (Shai-Hulud class)

### Community 186 - "on"
Cohesion: 0.40
Nodes (5): on, pull_request, push, workflow_dispatch, branches

### Community 188 - "Step 6: Validate and Test"
Cohesion: 0.33
Nodes (6): Debug Failures, Debug Taint Rules, Expected Output, Run Tests, Step 6: Validate and Test, Validate YAML Syntax

### Community 189 - ".remove"
Cohesion: 0.19
Nodes (10): a_node_package_is_loaded_after_it_is_installed(), a_pnpm_package_is_loaded_after_it_is_installed(), a_python_package_is_loaded_after_it_is_installed(), custom_scanner_images_are_named_in_the_description(), docker_args_memory_limit_defaults_to_2g_and_is_configurable(), env_lock(), import_in_the_sandbox(), mentions() (+2 more)

### Community 190 - "Step 4: Choose Pattern Operators"
Cohesion: 0.40
Nodes (5): Basic Pattern Matching, Focus Metavariable, Metavariable Filters, Scope Operators, Step 4: Choose Pattern Operators

### Community 191 - "Step 5: Write Taint Rules"
Cohesion: 0.40
Nodes (5): Basic Taint Structure, Step 5: Write Taint Rules, Taint Sanitizer Options, Taint Sink with Focus, Taint Source Options

### Community 192 - "steps"
Cohesion: 0.40
Nodes (5): linux-docker-apparmor-seccomp-pip-test, name, runs-on, steps, timeout-minutes

### Community 193 - "steps"
Cohesion: 0.40
Nodes (5): linux-docker-apparmor-seccomp-pnpm-test, name, runs-on, steps, timeout-minutes

### Community 194 - "Sandbox Infrastructure"
Cohesion: 0.40
Nodes (5): Capabilities and privileges, Probe batching, Sandbox Infrastructure, strace configuration, Unprivileged payload integrity

### Community 195 - "steps"
Cohesion: 0.40
Nodes (5): linux-docker-apparmor-seccomp-uv-test, name, runs-on, steps, timeout-minutes

### Community 196 - "lockfile-guards.sh"
Cohesion: 0.60
Nodes (3): npm_check(), refused(), lockfile-guards.sh script

### Community 197 - "Lockfile scale fixture"
Cohesion: 0.40
Nodes (4): Lockfile scale fixture, What the script checks about the fixture, Why `gyrseek.yaml` has exemptions, Why the versions are committed

### Community 198 - "env"
Cohesion: 0.19
Nodes (15): steps, GH_REPO, GH_TOKEN, MACOSX_DEPLOYMENT_TARGET, SHA, TAG, TARGET, steps (+7 more)

### Community 199 - "with"
Cohesion: 0.17
Nodes (12): with, create-storage-record, egress-policy, fetch-depth, if-no-files-found, merge-multiple, name, path (+4 more)

### Community 201 - "Step 2: Create Test Cases First"
Cohesion: 0.50
Nodes (4): Directory Structure, Step 2: Create Test Cases First, Test Annotations, Test Case Design

### Community 203 - "Troubleshooting"
Cohesion: 0.50
Nodes (4): Pattern Not Matching, Taint Not Propagating, Too Many False Positives, Troubleshooting

### Community 204 - "steps"
Cohesion: 0.40
Nodes (5): linux-docker-apparmor-seccomp-scale-test, name, runs-on, steps, timeout-minutes

### Community 205 - "import.sh"
Cohesion: 0.40
Nodes (3): DOCKER_CONFIG, HOME, import.sh script

### Community 206 - "release.yml"
Cohesion: 0.20
Nodes (9): concurrency, cancel-in-progress, group, env, CARGO_DEB_VERSION, RUST_VERSION, jobs, name (+1 more)

### Community 207 - "build_matrix_script_with"
Cohesion: 0.12
Nodes (24): a_scanner_image_is_checked_for_the_programs_the_probes_need(), artifact_scan_steps(), build_matrix_script_core(), build_matrix_script_with(), image_setup_steps(), import_invocation(), import_steps(), install_invocation() (+16 more)

### Community 208 - "extract_sensitive_file_reads"
Cohesion: 0.14
Nodes (14): extract_first_arg_fd(), extract_sensitive_file_reads(), is_sensitive_file_read(), lexical_clean_path(), parse_syscall_return(), test_appsec_evasion_bypasses(), test_appsec_evasion_exhaustive_variants(), test_extract_sensitive_file_reads() (+6 more)

### Community 210 - "malicious.sh"
Cohesion: 0.40
Nodes (4): DOCKER_CONFIG, fail(), HOME, malicious.sh script

### Community 211 - "sandbox_startup_exit_tests.rs"
Cohesion: 0.31
Nodes (6): docker_daemon_not_running_exits_1_with_a_hint(), docker_not_installed_exits_1(), fake_exe(), gyrseek_sandbox_env_var_is_ignored(), run_gyrseek(), unscanned_passthrough_does_not_initialize_the_sandbox()

### Community 212 - "InstallFailure"
Cohesion: 0.22
Nodes (10): install_failure_output_is_read_from_the_end_of_a_huge_log(), install_output_tail(), install_output_tail_is_printable_and_drops_strace_noise(), InstallFailure, only_missing_dependencies(), read_failure(), read_file_tail(), read_install_failure() (+2 more)

### Community 213 - "parse_global_options"
Cohesion: 0.33
Nodes (6): config_equals_form_preserves_equals_in_path(), config_path_starting_with_dash_is_accepted(), danger_disable_seccomp_parsing_edge_cases(), keeps_args_untouched_when_no_global_options_present(), parse_global_options(), parses_global_config_flag_and_strips_it_from_manager_args()

### Community 214 - "redact_urls"
Cohesion: 0.40
Nodes (6): a_reported_command_keeps_a_url_that_carries_no_secret(), redact_credentialed_urls(), redact_urls(), reduce_one_url(), reduce_urls(), refusals_never_print_credentials_or_query_tokens_from_lockfile_urls()

### Community 215 - "release"
Cohesion: 0.20
Nodes (10): release, attestations, id-token, environment, if, name, needs, permissions (+2 more)

### Community 216 - "build"
Cohesion: 0.25
Nodes (8): if, name, needs, permissions, runs-on, timeout-minutes, build, contents

### Community 217 - "verify"
Cohesion: 0.29
Nodes (7): verify, actions, if, name, permissions, runs-on, timeout-minutes

### Community 218 - "strategy"
Cohesion: 0.33
Nodes (6): strategy, runner, target, include, fail-fast, matrix

### Community 219 - "Behavioral Detection"
Cohesion: 0.18
Nodes (11): Behavioral Detection, Common Attack Patterns Caught, Git Clone Behavior Detection, How it works, How it works, Network Behavior Detection, Post-Install Artifact Behavior Detection, Process-Execution Behavior Detection (+3 more)

### Community 220 - "on"
Cohesion: 0.40
Nodes (5): on, pull_request, push, paths, tags

### Community 221 - "Prebuilt Scanner Images"
Cohesion: 0.33
Nodes (6): 1) Build the scanner images, 2) Use a prebuilt image, 3) Enable prebuilt mode globally (optional), 4) Verify images are usable, 5) Use pinned image digests (recommended for reproducibility), Prebuilt Scanner Images

### Community 222 - "updates"
Cohesion: 0.14
Nodes (13): patterns, prefix, default-days, actions, interval, updates, commit-message, cooldown (+5 more)

### Community 223 - "macos-build-and-test"
Cohesion: 0.40
Nodes (5): macos-build-and-test, name, runs-on, steps, timeout-minutes

### Community 224 - "steps"
Cohesion: 0.40
Nodes (5): rust-checks, name, runs-on, steps, timeout-minutes

### Community 225 - "forward_fail_closed_tests.rs"
Cohesion: 0.31
Nodes (9): forward_args, forward_original_command, forward_pinned_command, fake_binary(), forwarding_a_missing_host_binary_fails_closed(), test: missing host binary fails closed, forwarding_preserves_host_success_exit_status(), forwarding_propagates_host_nonzero_exit_status() (+1 more)

### Community 226 - "extends"
Cohesion: 0.40
Nodes (4): config:recommended, schedule:weekends, extends, $schema

### Community 227 - "ProbeTrace"
Cohesion: 0.11
Nodes (19): append_inventory(), collect_probe_traces_expecting(), container_name(), DockerRunner, HostRunner, import_missing_message(), is_timeout_exit(), npm_family_install_dir_flag() (+11 more)

### Community 228 - "scan_with_new_exec_and_failures"
Cohesion: 0.50
Nodes (4): a_candidate_that_ran_something_new_before_failing_reports_both(), a_failed_baseline_is_dropped_and_the_clean_ones_still_compare(), every_baseline_failing_leaves_nothing_to_compare(), scan_with_new_exec_and_failures()

### Community 229 - "load_yaml"
Cohesion: 0.29
Nodes (7): a_zero_import_timeout_falls_back_to_300_rather_than_disabling_it(), allow_run_is_off_unless_the_config_asks_for_it(), import_allowlists_are_read_separately_from_the_install_ones(), import_allowlists_reject_the_same_things_the_install_ones_do(), import_scanning_can_be_switched_off_and_given_its_own_timeout(), import_scanning_is_on_by_default_with_the_install_timeout(), load_yaml()

### Community 230 - "fs"
Cohesion: 0.26
Nodes (8): a_lockfile_hash_the_public_registry_does_not_publish_is_refused_before_the_scan(), LODASH_INTEGRITY, run_with_integrity(), the_real_lockfile_hash_passes_the_check(), pnpm_add_only_non_registry_specs_is_refused_without_scanning_package_json(), pnpm_add_reaches_scan_branch(), pnpm_command(), pnpm_install_scans_the_lockfile_not_package_json()

## Knowledge Gaps
- **74 isolated node(s):** `config:recommended`, `schedule:weekends`, `Import`, `Install`, `End` (+69 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 1022 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **52 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `gyrseek` connect `gyrseek` to `Network Behavior Detection`, `DOCKER_SECURITY.md`, `How It Works`, `Prebuilt Scanner Images`, `Usage`, `Sandbox Modes`, `Process-Execution Behavior Detection`, `Configuration`, `rewrite_args_with_pinned_versions`, `Quick Start`?**
  _High betweenness centrality (0.071) - this node is a cross-community bridge._
- **Are the 13 inferred relationships involving `load()` (e.g. with `baseline_count_zero_falls_back_to_default_two()` and `minimum_release_age_package_zero_disables_policy()`) actually correct?**
  _`load()` has 13 INFERRED edges - model-reasoned connections that need verification._
- **What connects `config:recommended`, `schedule:weekends`, `Import` to the rest of the system?**
  _74 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `unescape_strace_string` be split into smaller, more focused modules?**
  _Cohesion score 0.1111111111111111 - nodes in this community are weakly interconnected._
- **Why does `run()` connect `run` to `gyrseek`, `forward_fail_closed_tests.rs`, `build_runner_from_env`, `Bun Execution Detection & Exemptions`, `main.rs`, `strings`, `lock_routing_tests.rs`, `load_policy_config`, `SandboxRunner`, `.new`, `parse_global_options`, `redact_urls`, `runtime_image.rs`, `parsing.rs`?**
  _High betweenness centrality (0.042) - this node is a cross-community bridge._
- **Are the 13 inferred relationships involving `run()` (e.g. with `Fail-closed policy` and `shell_command_line()`) actually correct?**
  _`run()` has 13 INFERRED edges - model-reasoned connections that need verification._
- **Should `check_phase` be split into smaller, more focused modules?**
  _Cohesion score 0.05832147937411095 - nodes in this community are weakly interconnected._
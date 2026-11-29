#!/usr/bin/env bash
# Scans a package that really does read `~/.aws/credentials` from a `postinstall` hook, through the
# real binary and the real Docker sandbox, and requires gyrseek to block it *for that behaviour*.
#
# `@maverick-doan/ddd-brisbane-demo-package` is a deliberately attack-shaped demo package published
# for a conference talk. Only 0.3.0 carries the hook (`postinstall: node demo-aws-capture.mjs`);
# 0.1.0 and 0.2.0 are plain, and 0.4.0 onwards dropped it again. That makes it the Shai-Hulud shape
# gyrseek exists to catch: a version that suddenly executes a program its predecessors never did.
#
# The point of this test is *why* gyrseek exits 1, not that it does. A scanner that merely failed to
# install the package would also exit 1 and would look identical in CI, so the assertion is on the
# anomaly and its signature. The demo payload has no error handling and the sandbox has no AWS
# credentials to read, so its `postinstall` also exits non-zero and `install_failed` is reported
# next to the anomaly — that is expected here, and the test fails if `install_failed` is the *only*
# reason, because that would mean the behaviour was never observed.
#
# No gyrseek.yaml: this runs the command an operator would type, with the baselines gyrseek picks
# itself. That matters — it used to need pinned baselines, because the registry's own choice
# includes `0.0.0-stage`, an empty pre-release whose tarball pnpm cannot read, and one failed
# baseline used to discard the whole comparison. A pinned fixture hid that from CI while the bare
# command reported nothing (FIXED #532), so the pinning is gone on purpose: if the comparison ever
# becomes that brittle again, this test is what notices.
#
# usage: tests/e2e/malicious.sh <npm|pnpm> path/to/gyrseek [gyrseek options...]
set -euo pipefail

manager=$1
bin=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
shift 2
case "$manager" in
  npm) subcommand=install ;;
  pnpm) subcommand=add ;;
  *) echo "unknown manager: $manager" && exit 2 ;;
esac

package='@maverick-doan/ddd-brisbane-demo-package'
version=0.3.0

work=$(mktemp -d)
cleanup() {
  chmod -R u+w "$work" 2>/dev/null || true
  rm -rf "$work" || true
}
trap cleanup EXIT

# A fresh home: no personal registry settings or caches (Docker keeps its real configuration).
export DOCKER_CONFIG="${DOCKER_CONFIG:-$HOME/.docker}"
export HOME="$work/home"
mkdir -p "$HOME"
unset XDG_CONFIG_HOME XDG_CACHE_HOME XDG_DATA_HOME npm_config_registry NPM_CONFIG_REGISTRY \
  PNPM_HOME npm_config_store_dir

echo '{"name":"t","version":"1.0.0","private":true}' >"$work/package.json"

out=$(cd "$work" && "$bin" "$@" "$manager" "$subcommand" "$package@$version" 2>&1) && code=0 || code=$?

fail() {
  echo "FAIL ($manager): $1"
  echo "--- gyrseek output (exit $code) ---"
  echo "$out" | cut -c1-400
  exit 1
}

# This fixture lives on the public registry and is owned by someone else, so it can be unpublished
# or have 0.3.0 removed at any time. Say that plainly instead of letting it read as a detection
# regression, which is what the assertions below would report.
if grep -q "does not contain enough historical versions" <<<"$out"; then
  fail "the registry no longer serves enough versions of $package — the fixture may have been unpublished, not a detection regression"
fi

[ "$code" -eq 1 ] || fail "expected exit 1, got $code"
grep -q "process_exec_anomaly flagged" <<<"$out" ||
  fail "the install-time hook was not flagged as a process-execution anomaly"
grep -q "node|demo-aws-capture.mjs" <<<"$out" ||
  fail "the anomaly does not name the program the hook ran (node demo-aws-capture.mjs)"
grep -q "Clear behavioral report" <<<"$out" &&
  fail "the package must not be reported as clear"
# The scan has to have reached the comparison: a package blocked before it was ever run tells us
# nothing about the detection this test exists for.
grep -q "Comparing versions for '$package'" <<<"$out" ||
  fail "the scan never reached the version comparison"

echo "ok:   $manager blocked $package@$version for executing 'node demo-aws-capture.mjs', which its baselines never did"
if grep -q "install_failed" <<<"$out"; then
  echo "note: install_failed is reported alongside it — the demo payload throws when it cannot read"
  echo "      ~/.aws/credentials, which the sandbox does not have. The anomaly above is what blocks it."
fi

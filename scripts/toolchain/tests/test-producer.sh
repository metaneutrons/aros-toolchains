#!/usr/bin/env bash
# shellcheck disable=SC2016
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

script_dir=$(cd "$(dirname "$0")" && pwd -P)
source_root=$(cd "$script_dir/../../.." && pwd -P)
: "${AROS_TEST_SOURCE_ROOT:?AROS_TEST_SOURCE_ROOT must name the AROS source checkout}"
for obsolete in producer.py build-release.sh compatibility.sh offline-fetch.py host-python-env.py; do
    if [[ -e "$source_root/scripts/toolchain/$obsolete" || -L "$source_root/scripts/toolchain/$obsolete" ]]; then
        echo "obsolete producer entry point remains in the active tree: $obsolete" >&2
        exit 1
    fi
done
python3 - "$source_root/.github/workflows/toolchain-release.yml" <<'PY'
from pathlib import Path
import json
import hashlib
import sys
import tomllib

workflow_path = Path(sys.argv[1])
source_root = workflow_path.parents[2]
workflow = workflow_path.read_text(encoding="utf-8")


def fail(message: str) -> None:
    raise SystemExit(message)


executor = source_root / "toolchains/producer-executor-v1.toml"
if not executor.is_file() or executor.is_symlink():
    fail("native toolchain plan requires one regular producer executor contract")
runtime_lock = json.loads(
    (source_root / "toolchains/aros-tools-runtime-v1.json").read_text(encoding="utf-8")
)
executor_record = tomllib.loads(executor.read_text(encoding="utf-8"))


def require_runtime_binding(declaration: dict, runtime: dict) -> None:
    if declaration.get("schema_version") == 1:
        expected = runtime.get("source_commit")
    elif declaration.get("schema_version") == 2:
        selection = json.loads((source_root / "toolchains/compiler-sdk-ci-selection-v2.json").read_text())
        expected = selection.get("tools_commit")
        if declaration.get("groups") is None:
            fail("multi-family native executor requires committed input groups")
        for group in declaration["groups"]:
            for field in ("source_lock", "profiles"):
                if hashlib.sha256((source_root / group[field]).read_bytes()).hexdigest() != group[field + "_sha256"]:
                    fail("multi-family native executor document digest differs from its selected input")
    else:
        fail("native executor uses an unsupported selection schema")
    if declaration.get("tools_commit") != expected:
        fail("native executor tools commit must match its selected runtime source commit")


require_runtime_binding(executor_record, runtime_lock)
bad_executor = dict(executor_record)
bad_executor["tools_commit"] = "0" * 40
try:
    require_runtime_binding(bad_executor, runtime_lock)
except SystemExit as error:
    if str(error) != "native executor tools commit must match its selected runtime source commit":
        raise
else:
    fail("native executor runtime binding accepted a mismatched tools commit")

release_please = (source_root / ".github/workflows/release-please.yml").read_text(
    encoding="utf-8"
)
release_please_config = json.loads(
    (source_root / "release-please-config.json").read_text(encoding="utf-8")
)
if (
    release_please_config.get("release-type") != "simple"
    or release_please_config.get("initial-version") != "0.1.0"
    or release_please_config.get("include-component-in-tag") is not False
    or release_please_config.get("skip-github-release") is not True
    or "skip-github-release: true" not in release_please
    or "repositories: aros-toolchains" not in release_please
    or "environment: release-please" not in release_please
    or "gh release " in release_please
    or "git tag " in release_please
):
    fail("Release Please must prepare repository-scoped version PRs only")
if "\n  push:\n" in workflow:
    fail("a tag must not start the non-publishing qualification")
publish = (source_root / ".github/workflows/toolchain-publish.yml").read_text(encoding="utf-8")
draft_job, publish_job = publish.split("\n  publish:\n")
if (
    "    environment: release\n" not in publish_job
    or "draft=false" in draft_job
    or "--draft " not in draft_job
):
    fail("a release may only leave the draft state in the approved publish job")
if (source_root / "version.txt").read_text(encoding="utf-8").strip() != json.loads(
    (source_root / ".release-please-manifest.json").read_text(encoding="utf-8")
)["."]:
    fail("Release Please version file and manifest disagree")
if "## Changelog" in (source_root / "CHANGELOG.md").read_text(encoding="utf-8"):
    fail("Release Please changelog contains a duplicate bootstrap section")

# The release producer is bootstrapped from the signed runtime release. A
# source-built aros executable or the legacy shell/Python producer would
# silently change the producer implementation.
if "build-release.sh" in workflow:
    fail("release workflow must not invoke legacy build-release.sh")
if "scripts/toolchain/producer.py" in workflow or "scripts/toolchain/compatibility.sh" in workflow:
    fail("release workflow must use native aros producer commands, not legacy scripts")

# The locked aros-tools checkout action must keep its identity guards.
tools_action_path = source_root / ".github/actions/checkout-locked-aros-tools-source/action.yml"
if not tools_action_path.is_file() or tools_action_path.is_symlink():
    fail("locked aros-tools checkout action must be one regular local action")
tools_action = tools_action_path.read_text(encoding="utf-8")
for required in (
    "repository: metaneutrons/aros-tools",
    "commit=$(jq -er '.source_commit' \"$lock\")",
    "tree=$(jq -er '.source_tree' \"$lock\")",
    "ref: ${{ steps.identity.outputs.commit }}",
    "actions/checkout@",
    '"$(git rev-parse HEAD)" != "$EXPECTED_COMMIT"',
    '"$(git show -s --format=%T HEAD)" != "$EXPECTED_TREE"',
    'git status --porcelain --untracked-files=all',
):
    if required not in tools_action:
        fail(f"locked aros-tools checkout lost its identity guard: {required}")
PY
active_ccache_callers=(
    "$source_root/.github/workflows/ci.yml"
    "$source_root/.github/workflows/toolchain-release.yml"
)
if grep -n -F -- ' ccache' "${active_ccache_callers[@]}"; then
    echo "active native-producer callers must use aros cache compiler, not legacy aros ccache" >&2
    exit 1
fi
provenance_verifier="$source_root/scripts/toolchain/verify-provenance-attestation.sh"
[[ -f "$provenance_verifier" && ! -L "$provenance_verifier" ]]
bash -n "$provenance_verifier"
bash "$source_root/scripts/toolchain/tests/test-provenance-run-attempt.sh"
bash "$source_root/scripts/toolchain/tests/test-provenance-subject-manifest.sh"
python3 -B "$source_root/scripts/toolchain/tests/test-publish-release.py"
python3 -B "$source_root/scripts/toolchain/tests/test-artifact-origin.py"
python3 -B "$source_root/scripts/toolchain/tests/test-origin-retention-workflow.py"
python3 -B "$source_root/scripts/toolchain/tests/test-artifact-origin-source.py"
python3 -B "$source_root/scripts/toolchain/tests/test-release-matrix-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-stage-compiler-run-manifest-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-read-compiler-run-manifest-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-compiler-qualification-workflow-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-admit-sdk-compiler-manifest-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-consume-compiler-manifest-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-verify-compiler-manifest-receipts-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-sdk-qualification-workflow-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-read-sdk-reuse-baseline.py"
python3 -B "$source_root/scripts/toolchain/tests/test-sdk-reuse-inputs.py"
python3 -B "$source_root/scripts/toolchain/tests/test-sdk-reuse-observation.py"
python3 -B "$source_root/scripts/toolchain/tests/test-sdk-abi-surface.py"
python3 -B "$source_root/scripts/toolchain/tests/test-sdk-runtime-probe-v1.py"
python3 -B "$source_root/scripts/toolchain/tests/test-compiler-input-closure-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-required-compiler-payload-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-compiler-required-payload-policy.py"
python3 -B "$source_root/scripts/toolchain/tests/test-prepare-compiler-sdk-inputs-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-compiler-sdk-workflow-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-local-sdk-determinism-workflow.py"
python3 -B "$source_root/scripts/toolchain/tests/test-sdk-softfloat-marker.py"
python3 -B "$source_root/scripts/toolchain/tests/test-select-macos-native-llvm.py"
python3 -B "$source_root/scripts/toolchain/tests/test-native-host-preflights-v2.py"
bash -n "$source_root/scripts/toolchain/select-macos-native-llvm.sh"
shellcheck "$source_root/scripts/toolchain/select-macos-native-llvm.sh"
python3 -B "$source_root/scripts/toolchain/tests/test-compiler-sdk-route-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-qualify-owned-compiler-lane-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-retain-sdk-config-logs.py"
python3 -B "$source_root/scripts/toolchain/tests/test-read-native-owner-v2.py"
bash -n "$source_root/scripts/toolchain/read-native-owner-v2.sh"
shellcheck "$source_root/scripts/toolchain/read-native-owner-v2.sh"
python3 -B "$source_root/scripts/toolchain/tests/test-development-runtime-hosts.py"
python3 -B "$source_root/scripts/toolchain/tests/test-select-owner-artifacts-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-sdk-owner-matrix-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-sdk-package-inputs-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-compiler-candidate-assembly-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-sdk-candidate-assembly-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-release-candidate-assembly-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-native-release-evidence-selection-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-final-candidate-workflow-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-record-complete-qualification-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-qualification-record-workflow-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-release-admission-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-compiler-sdk-release-start-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-compiler-sdk-dispatch-claim-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-compiler-sdk-dispatch-binding-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-compiler-sdk-claim-upload-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-compiler-sdk-dispatcher-auth-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-compiler-sdk-authenticated-claim-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-verify-claimed-compiler-sdk-start-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-authenticate-compiler-sdk-native-candidate-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-compiler-sdk-native-identity-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-verify-compiler-sdk-dispatch-binding-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-authenticated-claim-cli-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-construct-compiler-sdk-start-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-seal-compiler-sdk-start-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-compiler-sdk-start-artifact-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-select-compiler-sdk-start-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-create-compiler-sdk-candidate-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-release-draft-config-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-protected-start-template-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-protected-dispatch-template-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-v2-runtime-interface.py"
python3 -B "$source_root/scripts/toolchain/tests/test-prepare-recovery-request-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-audit-isolated-release-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-compiler-owner-matrix-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-collect-compiler-owners-v2.py"
bash -n "$source_root/scripts/toolchain/collect-compiler-owners-v2.sh"
shellcheck "$source_root/scripts/toolchain/collect-compiler-owners-v2.sh"
python3 -B "$source_root/scripts/toolchain/tests/test-collect-sdk-owners-v2.py"
bash -n "$source_root/scripts/toolchain/collect-sdk-owners-v2.sh"
shellcheck "$source_root/scripts/toolchain/collect-sdk-owners-v2.sh"
python3 -B "$source_root/scripts/toolchain/tests/test-gcc-checksum-inputs.py"
python3 -B "$source_root/scripts/toolchain/tests/test-gcc-checksum-caller.py"
python3 -B "$source_root/scripts/toolchain/tests/test-sdk-owner-action-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-stage-sdk-owner-payload-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-sdk-owner-transport-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-read-sdk-owner-v2.py"
bash -n "$source_root/scripts/toolchain/read-sdk-owner-v2.sh"
shellcheck "$source_root/scripts/toolchain/read-sdk-owner-v2.sh"
python3 -B "$source_root/scripts/toolchain/tests/test-cache-archive-transport.py"
python3 -B "$source_root/scripts/toolchain/tests/test-collect-native-cargo-caches-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-build-lane-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-stage-native-owner-payload-v2.py"
python3 -B "$source_root/scripts/toolchain/tests/test-native-lane-transport.py"
python3 -B "$source_root/scripts/toolchain/tests/test-admit-lane-v2.py"
bash -n "$source_root/scripts/toolchain/admit-lane-v2.sh"
shellcheck "$source_root/scripts/toolchain/admit-lane-v2.sh"
python3 - "$source_root" <<'PY'
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

source_root = Path(sys.argv[1])
tag_validator = source_root / "scripts/toolchain/validate-release-tag.py"
if not tag_validator.is_file() or tag_validator.is_symlink():
    raise SystemExit("release-tag policy must have one regular shared validator")

with TemporaryDirectory(prefix="aros-release-tag-test-") as temporary:
    output_path = Path(temporary) / "github-output"
    for tag, expected_prerelease in (
        ("v0.1.0", False),
        ("v1.0.0", False),
        ("v0.1.0-rc.1", True),
        ("v0.1.0-rc.12", True),
    ):
        result = subprocess.run(
            [sys.executable, str(tag_validator), tag, str(output_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        expected = f"prerelease={str(expected_prerelease).lower()}\n"
        if result.returncode != 0 or output_path.read_text(encoding="utf-8") != expected:
            raise SystemExit(f"release tag was rejected or misclassified: {tag}: {result.stderr}")
        output_path.unlink()

    for invalid_tag in (
        "toolchain-v1-20260924",
        "v0.01.0",
        "v00.1.0",
        "v0.1.00",
        "v0.1.0-rc.0",
        "v0.1.0-rc.01",
        "v0.1.0-rc1",
        "v0.1.0-stable",
        "v0.1.0+build.1",
        "v٠.١.٠",
    ):
        result = subprocess.run(
            [sys.executable, str(tag_validator), invalid_tag, str(output_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode == 0 or output_path.exists():
            raise SystemExit(f"invalid release tag was accepted or emitted output: {invalid_tag}")
recursive_checkout = source_root / ".github/actions/checkout-pinned-recursive-source/action.yml"
if not recursive_checkout.is_file() or recursive_checkout.is_symlink():
    raise SystemExit("recursive source checkout must use one regular local composite action")
recursive_action = recursive_checkout.read_text(encoding="utf-8")
for required in (
    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    "submodules: false",
    'EXPECTED_COMMIT: ${{ inputs.ref }}',
    "^[0-9a-f]{40}$",
    "git submodule sync --recursive",
    "for attempt in 1 2 3 4 5; do",
    "submodule update --init --recursive --jobs 1",
    "git submodule status --recursive",
    "exhausted five network attempts",
):
    if required not in recursive_action:
        raise SystemExit(f"recursive source checkout lost closed retry contract: {required}")
apt_source_action = source_root / ".github/actions/disable-google-chrome-apt-source/action.yml"
action = apt_source_action.read_text(encoding="utf-8")
for required in (
    "/etc/apt/sources.list.d/google-chrome.list",
    "/etc/apt/sources.list.d/google-chrome.list.save",
    "/etc/apt/sources.list.d/google-chrome.sources",
    "dl.google.com/linux/chrome",
    "unexpected Google Chrome APT source remains after isolation",
):
    if required not in action:
        raise SystemExit("Ubuntu APT source isolation lost its fail-closed Chrome guard")
PY
python3 - "$AROS_TEST_SOURCE_ROOT" \
    "$source_root/.github/workflows/ci.yml" <<'PY'
import re
import subprocess
import sys
from pathlib import Path

aros_source = Path(sys.argv[1]).resolve()
workflows = [Path(item) for item in sys.argv[2:]]
if not aros_source.is_dir() or aros_source.is_symlink():
    raise SystemExit("AROS source contract checkout must be a regular directory")
source_commit = subprocess.check_output(
    ["git", "-C", str(aros_source), "rev-parse", "HEAD"], text=True
).strip()
if re.fullmatch(r"[0-9a-f]{40}", source_commit) is None:
    raise SystemExit("AROS source contract checkout must resolve to a full Git commit")

for workflow_path in workflows:
    workflow = workflow_path.read_text(encoding="utf-8")
    match = re.search(r"^  AROS_SOURCE_COMMIT: ([0-9a-f]{40})$", workflow, re.MULTILINE)
    if match is None or match.group(1) != source_commit:
        raise SystemExit(f"{workflow_path.name} must pin the checked-out AROS source contract")
PY
python3 - "$source_root/.github/workflows/ci.yml" \
    "$source_root/.github/workflows/toolchain-release.yml" <<'PY'
from pathlib import Path
import sys

contracts = Path(sys.argv[1]).read_text(encoding="utf-8")
release = Path(sys.argv[2]).read_text(encoding="utf-8")

for name, workflow in {
    "ordinary producer contracts": contracts,
    "release qualification": release,
}.items():
    if "macos-15-intel" in workflow or "macos-x86_64" in workflow:
        raise SystemExit(f"{name} must not consume suspended Intel macOS capacity")
if "uses: ./.github/actions/materialize-aros-tools-runtime" not in release:
    raise SystemExit("release qualification must materialize the released runtime at every executable boundary")
if "TOOLS_RUNTIME_LOCK: toolchains/aros-tools-runtime-v1.json" not in release:
    raise SystemExit("release qualification must bind the one committed aros-tools runtime lock")
runtime_action = (Path(sys.argv[2]).parents[1] / "actions" / "materialize-aros-tools-runtime" / "action.yml")
action = runtime_action.read_text(encoding="utf-8")
for required in (
    "sigstore/cosign-installer@6f9f17788090df1f26f669e9d70d6ae9567deba6",
    "sleep 20",
    "materialize-aros-tools-runtime.py",
    "GH_TOKEN: ${{ github.token }}",
):
    if required not in action:
        raise SystemExit(f"released runtime materializer lost required trust boundary: {required}")
PY
python3 -B "$source_root/scripts/ci/tests/test-markdown-links.py"
python3 -B "$source_root/scripts/ci/tests/test-plan-changes.py"
python3 -B "$source_root/scripts/ci/tests/test-workflow-scope.py"
python3 -B "$script_dir/test-compiler-python-closure.py"
python3 -B "$script_dir/test-gnu-rv32-inputs.py"
python3 -B "$script_dir/test-aros-tools-runtime.py"
temporary=$(mktemp -d "${TMPDIR:-/tmp}/aros-toolchain-producer-test.XXXXXX")
case "$temporary" in
    "${TMPDIR:-/tmp}"/aros-toolchain-producer-test.*) ;;
    *) echo "refusing unsafe temporary directory: $temporary" >&2; exit 1 ;;
esac
trap 'rm -rf "$temporary"' EXIT

seed_script="$source_root/scripts/toolchain/seed-compatibility-zlib.sh"
seed_archive="$source_root/toolchains/source-seeds/chromium-zlib-2b1b62fe.tar.gz"
ports_lock="$source_root/toolchains/compatibility-ports-sdk-v3.json"
mkdir -p "$temporary/seed-positive" "$temporary/seed-corrupt" "$temporary/seed-mismatched-lock"
bash "$seed_script" "$ports_lock" "$temporary/seed-positive" "$seed_archive" >/dev/null
cmp "$seed_archive" "$temporary/seed-positive/zlib.tar.gz"
command cp "$seed_archive" "$temporary/corrupt-zlib.tar.gz"
printf 'corrupt\n' >> "$temporary/corrupt-zlib.tar.gz"
if bash "$seed_script" "$ports_lock" "$temporary/seed-corrupt" "$temporary/corrupt-zlib.tar.gz" >/dev/null 2>&1; then
    echo 'Chromium zlib seed accepted modified bytes' >&2
    exit 1
fi
test ! -e "$temporary/seed-corrupt/zlib.tar.gz"
jq '(.inputs[] | select(.id == "chromium-zlib-2b1b62fe") | .sha256) = "0000000000000000000000000000000000000000000000000000000000000000"' \
    "$ports_lock" > "$temporary/mismatched-ports-lock.json"
if bash "$seed_script" "$temporary/mismatched-ports-lock.json" "$temporary/seed-mismatched-lock" "$seed_archive" >/dev/null 2>&1; then
    echo 'Chromium zlib seed accepted a mismatched source lock' >&2
    exit 1
fi
test ! -e "$temporary/seed-mismatched-lock/zlib.tar.gz"

mkdir -p "$temporary/provenance-inventory" "$temporary/provenance-bin"
printf '%s\n' 'first attested payload' > "$temporary/provenance-inventory/first.bin"
printf '%s\n' 'second attested payload' > "$temporary/provenance-inventory/second.json"
printf '%s\n' 'retained provenance bundle' > "$temporary/provenance-inventory/toolchain-provenance.sigstore.json"
first_digest=$(shasum -a 256 "$temporary/provenance-inventory/first.bin" | awk '{print $1}')
second_digest=$(shasum -a 256 "$temporary/provenance-inventory/second.json" | awk '{print $1}')
bundle_digest=$(shasum -a 256 "$temporary/provenance-inventory/toolchain-provenance.sigstore.json" | awk '{print $1}')
printf '%s  %s\n' "$first_digest" first.bin > "$temporary/provenance-inventory/SHA256SUMS"
printf '%s  %s\n' "$second_digest" second.json >> "$temporary/provenance-inventory/SHA256SUMS"
printf '%s  %s\n' "$bundle_digest" toolchain-provenance.sigstore.json >> "$temporary/provenance-inventory/SHA256SUMS"
jq -n --arg first "$first_digest" --arg second "$second_digest" '
    [{verificationResult: {statement: {subject: [
        {name: "first.bin", digest: {sha256: $first}},
        {name: "second.json", digest: {sha256: $second}}
    ]}}}]
' > "$temporary/provenance-response.json"
printf '%s\n' '{}' > "$temporary/provenance-bundle.json"
cat > "$temporary/provenance-bin/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == attestation && "$2" == verify ]]
cat "$FAKE_GH_ATTESTATION_RESPONSE"
EOF
chmod +x "$temporary/provenance-bin/gh"
FAKE_GH_ATTESTATION_RESPONSE="$temporary/provenance-response.json" \
PATH="$temporary/provenance-bin:$PATH" \
"$provenance_verifier" \
    --checksums "$temporary/provenance-inventory/SHA256SUMS" \
    --bundle "$temporary/provenance-bundle.json" \
    --exclude-subject toolchain-provenance.sigstore.json \
    --repository metaneutrons/aros-toolchains \
    --signer-workflow metaneutrons/aros-toolchains/.github/workflows/toolchain-release.yml \
    --source-digest 0123456789abcdef0123456789abcdef01234567 \
    --source-ref refs/tags/v0.1.0-fixture \
    --output "$temporary/verified-provenance.json" >/dev/null
jq -e 'type == "array" and length == 1' "$temporary/verified-provenance.json" >/dev/null
if FAKE_GH_ATTESTATION_RESPONSE="$temporary/provenance-response.json" \
    PATH="$temporary/provenance-bin:$PATH" \
    "$provenance_verifier" \
        --checksums "$temporary/provenance-inventory/SHA256SUMS" \
        --bundle "$temporary/provenance-bundle.json" \
        --repository metaneutrons/aros-toolchains \
        --signer-workflow metaneutrons/aros-toolchains/.github/workflows/toolchain-release.yml \
        --source-digest 0123456789abcdef0123456789abcdef01234567 \
        --source-ref refs/tags/v0.1.0-fixture \
        --output "$temporary/unexpected-provenance.json" >/dev/null 2>&1; then
    echo "provenance verifier accepted a final checksum inventory without excluding its bundle" >&2
    exit 1
fi

echo "native toolchain release contract test passed"

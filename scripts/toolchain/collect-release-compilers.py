#!/usr/bin/env python3
"""Collect the compiler packages of one successful compiler qualification run.

The signed manifest of the run names every package with the SHA-256 that both
independent builds produced. Only packages that match it are kept. The run may
belong to an earlier commit of main; the caller gets that commit, the upstream
AROS commit and the aros-tools commit the compilers were built from.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

WORKFLOW = ".github/workflows/toolchain-compilers-v2.yml"
SELECTION = "toolchains/compiler-sdk-ci-selection-v2.json"


def require(condition, message):
    if not condition:
        sys.exit(f"error: {message}")


def run(*command):
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    require(result.returncode == 0, f"{' '.join(command[:4])} failed: {result.stderr.strip()}")
    return result.stdout


def sha256(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def check_files(root, files):
    """The directory holds exactly the named files with the recorded bytes."""
    present = {str(path.relative_to(root)) for path in root.rglob("*") if not path.is_dir()}
    require(present == set(files), f"unexpected inventory in {root.name}")
    for name, record in files.items():
        path = root / name
        require(path.is_file() and not path.is_symlink() and path.stat().st_size == record["size"]
                and sha256(path) == record["sha256"], f"{name} differs from its signed record")


def lane_artifact(lane, run_id, attempt):
    key = "".join(f"{part}\0" for part in (lane["group_id"], lane["host"], lane["target_profile"], "a"))
    return f"native-v2-{hashlib.sha256(key.encode()).hexdigest()}-{run_id}-{attempt}"


def compiler_of(lock):
    """Family and versions of the compiler that a source lock describes."""
    record = {"family": lock["family"], "compiler_version": lock["version"]}
    versions = [source["version"] for source in lock["sources"] if source["component"] == "binutils"]
    return record | {"binutils_version": version for version in versions}


def select_run(repository, run_id):
    selected = json.loads(run("gh", "api", f"repos/{repository}/actions/runs/{run_id}"))
    require(selected["path"] == WORKFLOW, "the run is not a compiler qualification")
    require(selected["status"] == "completed" and selected["conclusion"] == "success",
            "the compiler qualification did not succeed")
    require(selected["event"] == "workflow_dispatch" and selected["head_branch"] == "main"
            and selected["head_repository"]["full_name"] == repository,
            "the compiler qualification did not run on main")
    commit = selected["head_sha"]
    require(re.fullmatch(r"[0-9a-f]{40}", commit), "the run has no commit")
    ancestor = subprocess.run(["git", "merge-base", "--is-ancestor", commit, "HEAD"], check=False)
    require(ancestor.returncode == 0, "the compiler commit is not part of this history")
    return commit, selected["run_attempt"]


def read_manifest(repository, run_id, attempt, commit, work):
    download = ("gh", "run", "download", str(run_id), "--repo", repository)
    payload, proof = work / "manifest", work / "proof"
    run(*download, "--name", f"compiler-manifest-v2-{run_id}-{attempt}", "--dir", str(payload))
    run(*download, "--name", f"compiler-manifest-v2-proof-{run_id}-{attempt}", "--dir", str(proof))
    run("gh", "attestation", "verify", str(proof / "origin.json"),
        "--bundle", str(proof / "origin.sigstore.json"), "--repo", repository,
        "--signer-workflow", f"{repository}/{WORKFLOW}", "--source-digest", commit,
        "--source-ref", "refs/heads/main", "--deny-self-hosted-runners")
    origin = json.loads((proof / "origin.json").read_text())
    context = origin["context"]
    require(context["repository"] == repository and context["producer_commit"] == commit
            and context["run_id"] == run_id and context["run_attempt"] == attempt
            and context["workflow"] == WORKFLOW, "the signed manifest belongs to another run")
    check_files(payload, origin["files"])
    return payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--host", help="collect only the packages of this build host")
    parser.add_argument("--profile", help="collect only the packages of this target profile")
    options = parser.parse_args()
    options.output_dir.mkdir(parents=True)

    commit, attempt = select_run(options.repository, options.run_id)
    selection = json.loads(run("git", "show", f"{commit}:{SELECTION}"))
    compilers = {group["id"]: compiler_of(json.loads(run("git", "show", f"{commit}:{group['source_lock']}")))
                 for group in selection["groups"]}
    packages = []
    with tempfile.TemporaryDirectory(dir=options.output_dir.parent) as directory:
        work = Path(directory)
        manifest = read_manifest(options.repository, options.run_id, attempt, commit, work)
        bindings = json.loads((manifest / "manifest.json").read_text())["bindings"]
        lanes = json.loads((manifest / "compiler-evidence-fragment.json").read_text())["assets"]
        for asset, lane in sorted(lanes.items()):
            if (options.host or lane["host"]) != lane["host"] or \
                    (options.profile or lane["target_profile"]) != lane["target_profile"]:
                continue
            receipt = json.loads((manifest / "comparisons" / f"{asset}.json").read_text())
            require(receipt["byte_identical"] is True, f"{asset} was not reproduced")
            members = {member["name"]: member for member in receipt["members"]}
            require(asset in members, f"{asset} is missing from its comparison")
            payload = work / "lane"
            run("gh", "run", "download", str(options.run_id), "--repo", options.repository,
                "--name", lane_artifact(lane, options.run_id, attempt), "--dir", str(payload))
            check_files(payload / "package", members)
            for name in members:
                shutil.move(payload / "package" / name, options.output_dir / name)
            shutil.rmtree(payload)
            packages.append({"archive": asset, "archive_root": "toolchain", **compilers[lane["group_id"]],
                             "host": lane["host"], "profile": lane["target_profile"], "sha256": members[asset]["sha256"],
                             "bytes": members[asset]["size"]})
    require(packages, "no compiler package matches the selection")
    require(selection["tools_commit"] == bindings["tools_commit"],
            "the signed manifest names another aros-tools commit")
    print(json.dumps({"schema": "aros-release-compilers-v1", "run_id": options.run_id,
                      "run_attempt": attempt, "producer_commit": commit,
                      "source_commit": selection["source_commit"],
                      "tools_commit": selection["tools_commit"], "packages": packages}, indent=2))


if __name__ == "__main__":
    main()

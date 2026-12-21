#!/usr/bin/env bash
# Pack the corresponding source of one release: the upstream AROS tree with its
# submodules, the locked third-party archives, aros-tools (the collector) with
# its vendored crates, and this repository at the commit that built the compilers.
set -euo pipefail

(($# == 6)) || {
    echo 'usage: package-release-sources.sh AROS_DIR PORTS_DIR TOOLS_DIR PRODUCER_COMMIT NAME OUTPUT_DIR' >&2
    exit 64
}
aros=$(cd "$1" && pwd)
ports=$(cd "$2" && pwd)
tools=$(cd "$3" && pwd)
producer_commit=$4
name=$5
output=$(cd "$6" && pwd)
[[ "$name" =~ ^[A-Za-z0-9._-]+$ && "$producer_commit" =~ ^[0-9a-f]{40}$ ]]
export LC_ALL=C TZ=UTC
repository=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
for tree in "$aros" "$tools"; do
    [[ -z "$(git -C "$tree" status --porcelain --untracked-files=all)" ]] || {
        echo "error: $tree is not clean" >&2
        exit 1
    }
done
[[ -z "$(git -C "$aros" submodule status --recursive | grep '^[-+U]' || true)" ]] || {
    echo 'error: an AROS submodule is not at its pinned commit' >&2
    exit 1
}
epoch=$(git -C "$aros" log -1 --format=%ct)
stage=$(mktemp -d "$output/.sources.XXXXXX")
trap 'rm -rf "$stage"' EXIT
root=$stage/$name
mkdir -p "$root/aros" "$root/aros-tools" "$root/aros-toolchains"
tar -C "$aros" --exclude=.git -cf - . | tar -xf - -C "$root/aros"
cp -a "$ports" "$root/third-party"
git -C "$tools" archive HEAD | tar -xf - -C "$root/aros-tools"
(cd "$root/aros-tools" && mkdir -p .cargo &&
    cargo vendor --locked --quiet vendor > "$stage/vendor.toml" && cat "$stage/vendor.toml" >> .cargo/config.toml)
git -C "$repository" archive "$producer_commit" | tar -xf - -C "$root/aros-toolchains"
cat > "$root/README.md" <<README
# Corresponding source

- \`aros/\`: aros-development-team/AROS at $(git -C "$aros" rev-parse HEAD), with its submodules
- \`third-party/\`: the unmodified archives that the compilers and the SDK were built from
- \`aros-tools/\`: metaneutrons/aros-tools at $(git -C "$tools" rev-parse HEAD), with its crates in \`vendor/\`
- \`aros-toolchains/\`: the build recipes and source patches at $producer_commit

Every component keeps its own licence and notices.
README
chmod -R u=rwX,go=rX "$root"
tar --sort=name --format=posix --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
    --mtime="@$epoch" --owner=0 --group=0 --numeric-owner -C "$stage" -cf - "$name" |
    xz -T4 -6 > "$output/$name.tar.xz"

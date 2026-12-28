#!/usr/bin/env bash
# Build one Developer SDK from an unmodified upstream AROS checkout with an
# already qualified GNU or LLVM compiler package, using upstream's own `make sdk`.
#
# The compiler is extracted into the work directory, so the package itself is
# never changed. With LLVM, `make sdk` also rebuilds the target libraries of the
# compiler and installs them into that copy; the checks therefore use a second,
# untouched copy. The SDK is linked against four times (C and C++, in place and
# after a move to another path) before it is packed.
set -euo pipefail

usage() {
    cat >&2 <<'USAGE'
usage: build-upstream-sdk.sh --compiler-archive FILE --compiler-sha256 SHA256
         --source-dir DIR --target ARCH-CPU --triple TRIPLE
         --family gnu --compiler-version V --binutils-version V |
         --family llvm --compiler-version V
         --ports-dir DIR --work-dir DIR --output-dir DIR [--jobs N]

--ports-dir holds the locked sources of fetch-upstream-sdk-sources.py.
USAGE
    exit 64
}

fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

compiler_archive='' compiler_sha256='' source_dir='' target='' triple=''
family='' compiler_version='' binutils_version='' work_dir='' output_dir='' ports_dir='' jobs=2
while (($#)); do
    (($# >= 2)) || usage
    case "$1" in
        --compiler-archive) compiler_archive=$2 ;;
        --compiler-sha256) compiler_sha256=$2 ;;
        --source-dir) source_dir=$2 ;;
        --target) target=$2 ;;
        --triple) triple=$2 ;;
        --family) family=$2 ;;
        --compiler-version) compiler_version=$2 ;;
        --binutils-version) binutils_version=$2 ;;
        --work-dir) work_dir=$2 ;;
        --output-dir) output_dir=$2 ;;
        --ports-dir) ports_dir=$2 ;;
        --jobs) jobs=$2 ;;
        *) usage ;;
    esac
    shift 2
done
for value in "$compiler_archive" "$compiler_sha256" "$source_dir" "$target" "$triple" \
    "$family" "$compiler_version" "$ports_dir" "$work_dir" "$output_dir"; do
    [[ -n "$value" ]] || usage
done
case "$family" in
    gnu) [[ -n "$binutils_version" ]] || usage; sdk_compiler=gcc$compiler_version ;;
    llvm) [[ -z "$binutils_version" ]] || usage; sdk_compiler=llvm$compiler_version ;;
    *) usage ;;
esac
[[ "$target" =~ ^[a-z0-9]+-[a-z0-9_]+$ ]] || fail "unsafe target $target"
[[ "$jobs" =~ ^[1-9][0-9]*$ ]] || fail "unsafe job count $jobs"
[[ ! -e "$work_dir" && ! -e "$output_dir" ]] || fail 'work and output directories must not exist'

scripts=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
probes=$(cd "$scripts/../../toolchains/sdk-probes" && pwd)
source_dir=$(cd "$source_dir" && pwd)
mkdir -p "$work_dir" "$output_dir"
work_dir=$(cd "$work_dir" && pwd)
output_dir=$(cd "$output_dir" && pwd)
# The build writes markers beside the archives, so it gets a private copy.
cp -a "$ports_dir" "$work_dir/ports"
ports_dir=$work_dir/ports

export LC_ALL=C TZ=UTC PYTHONDONTWRITEBYTECODE=1
SOURCE_DATE_EPOCH=$(git -C "$source_dir" log -1 --format=%ct)
export SOURCE_DATE_EPOCH
source_commit=$(git -C "$source_dir" rev-parse HEAD)
[[ -z "$(git -C "$source_dir" status --porcelain --untracked-files=all)" ]] ||
    fail 'the AROS checkout is not clean'

sha256() { sha256sum "$1" | cut -d' ' -f1; }
[[ "$(sha256 "$compiler_archive")" == "$compiler_sha256" ]] ||
    fail 'the compiler archive differs from its selected SHA-256'

# The archive has one root, "toolchain".
tar -xJf "$compiler_archive" -C "$work_dir"
toolchain=$work_dir/toolchain
if [[ "$family" == gnu ]]; then
    found_version=$("$toolchain/$triple-gcc" -dumpfullversion)
    configure_options=(--with-toolchain=gnu --with-gcc-version="$compiler_version"
        --with-binutils-version="$binutils_version")
    linking_toolchain=$toolchain
else
    found_version=$("$toolchain/bin/clang" -dumpversion)
    configure_options=(--with-toolchain=llvm --with-llvm-version="$compiler_version")
    linking_toolchain=$work_dir/packaged/toolchain
    mkdir "$work_dir/packaged"
    cp -a "$toolchain" "$linking_toolchain"
fi
[[ "$found_version" == "$compiler_version" ]] ||
    fail "the compiler package has version $found_version"

# Upstream downloads what it does not find, partly without a checksum.
# Its own markers are empty files.
port_sources() { (cd "$ports_dir" && find . -type f -size +0 -print0 | sort -z | xargs -0 -r sha256sum); }
locked_sources=$(port_sources)
[[ -n "$locked_sources" ]] || fail 'the source directory is empty'

build=$work_dir/build
mkdir "$build"
(
    cd "$build"
    "$source_dir/configure" --target="$target" "${configure_options[@]}" \
        --with-aros-toolchain=yes --with-aros-toolchain-install="$toolchain" \
        --with-portssources="$ports_dir"
) > "$output_dir/configure.log" 2>&1 || { tail -40 "$output_dir/configure.log" >&2; fail 'configure failed'; }
make -C "$build" -j "$jobs" sdk > "$output_dir/make-sdk.log" 2>&1 || {
    grep -n -E 'error|Error|ERROR|failed' "$output_dir/make-sdk.log" | tail -20 >&2
    tail -40 "$output_dir/make-sdk.log" >&2
    fail 'make sdk failed'
}
[[ -z "$(git -C "$source_dir" status --porcelain --untracked-files=all)" ]] ||
    fail 'make sdk changed the AROS checkout'

[[ "$(port_sources)" == "$locked_sources" ]] || {
    diff <(printf '%s\n' "$locked_sources") <(port_sources) >&2 || true
    fail 'the build fetched or changed a source that is not locked'
}

# Upstream puts a build variant such as "smp" into the directory name.
developers=("$build"/bin/*/AROS/Developer)
((${#developers[@]} == 1)) || fail 'make sdk left several Developer directories'
developer=${developers[0]}
[[ -f "$developer/lib/startup.o" && -f "$developer/include/exec/types.h" ]] ||
    fail 'make sdk left no complete Developer directory'
# The target's code generation options. The compilers do not default to all of
# them: without them an ARM program does not link against the SDK.
cat > "$work_dir/flags.mk" <<'MAKE'
include $(SRCDIR)/config/aros.cfg
sdk-compiler-flags:
	@printf '%s\n' '$(TARGET_ISA_CFLAGS)'
MAKE
flags=$(make -s --no-print-directory -C "$build" -f Makefile -f "$work_dir/flags.mk" sdk-compiler-flags)
[[ "$flags" =~ ^-[A-Za-z0-9_+=.\ -]+$ ]] || fail "unexpected target options: $flags"
sdk=$work_dir/stage/sdk
mkdir -p "$sdk"
for part in include lib lib32; do
    [[ ! -d "$developer/$part" ]] || cp -a "$developer/$part" "$sdk/$part"
done
cp "$source_dir/LICENSE" "$source_dir/LICENSE.Author" "$source_dir/LICENSE.GPL" \
    "$source_dir/LICENSE.LGPL" "$source_dir/LEGAL" "$source_dir/ACKNOWLEDGEMENTS" "$sdk/"
python3 -I "$scripts/write-sdk-licenses.py" --lock "$scripts/../../toolchains/upstream-sdk-sources.json" \
    --family "$family" --target "$target" --ports-dir "$ports_dir" --source-dir "$source_dir" --source-commit "$source_commit" \
    --source-date "$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%d)" --output-dir "$sdk/licenses"
# genmodule names its input by absolute path in a comment of each generated
# header; name it relative to the source tree. Libtool archives only describe
# the build directory and are of no use in a relocatable SDK.
find "$sdk" -name '*.la' -delete
grep -rlIF -- "$source_dir/" "$sdk/include" | tr '\n' '\0' |
    xargs -0 -r sed -i "s|Automatically generated from '$source_dir/|Automatically generated from '|"
chmod -R u=rwX,go=rX "$sdk"
# ar records the numeric account that ran the build.
python3 -I "$scripts/clear-archive-owners.py" "$sdk"
[[ -z "$(find "$sdk" ! -type f ! -type d ! -type l -print -quit)" ]] ||
    fail 'the SDK contains special files'

python3 -I "$scripts/check-upstream-sdk.py" --sdk "$sdk" --toolchain "$linking_toolchain" \
    --family "$family" --triple "$triple" --flags="$flags" --probes "$probes" --work-dir "$work_dir/links" \
    --forbidden-prefix "$work_dir" --forbidden-prefix "$source_dir" \
    --report "$output_dir/checks.json"

name=aros-sdk-$sdk_compiler-$target
tar --sort=name --format=posix --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
    --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
    -C "$work_dir/stage" -cf - sdk | xz -T1 -9 > "$output_dir/$name.tar.xz"
python3 -I - "$output_dir/$name" "$target" "$triple" "$source_commit" "$SOURCE_DATE_EPOCH" \
    "$family" "$compiler_version" "$(basename "$compiler_archive")" "$compiler_sha256" "$flags" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

base, target, triple, commit, epoch, family, version, compiler, compiler_sha256, flags = sys.argv[1:]
archive = Path(base + ".tar.xz")
with archive.open("rb") as handle:
    digest = hashlib.file_digest(handle, "sha256").hexdigest()
record = {
    "schema": "aros-upstream-sdk-v1",
    "archive": archive.name,
    "archive_root": "sdk",
    "sha256": digest,
    "bytes": archive.stat().st_size,
    "target": target,
    "target_triple": triple,
    "family": family,
    "compiler_version": version,
    "compiler_flags": flags.split(),
    "source_repository": "aros-development-team/AROS",
    "source_commit": commit,
    "source_date_epoch": int(epoch),
    "built_with": "make sdk",
    "compiler": {"archive": compiler, "sha256": compiler_sha256},
}
text = json.dumps(record, indent=2) + "\n"
Path(base + ".json").write_text(text)
print(text, end="")
PY

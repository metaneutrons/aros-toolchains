# AROS Toolchains

[![Producer contracts](https://github.com/metaneutrons/aros-toolchains/actions/workflows/ci.yml/badge.svg)](https://github.com/metaneutrons/aros-toolchains/actions/workflows/ci.yml)

**Verified AROS cross-toolchain releases, built with
[`aros-tools`](https://github.com/metaneutrons/aros-tools).**

Most developers should start with [`aros-tools`](https://github.com/metaneutrons/aros-tools),
the user-facing `aros` CLI. This repository contains the pinned inputs and
qualification pipeline that turn its native toolchain builds into downloadable
releases. It contains neither a second compiler implementation nor AROS
source code.

[Install `aros-tools`](https://aros.metaneutrons.cc/aros-tools/getting-started/installation/) ·
[Toolchain guide](https://aros.metaneutrons.cc/aros-tools/workflows/toolchains/) ·
[Releases](https://github.com/metaneutrons/aros-toolchains/releases) ·
[Producer contract](toolchains/README.md)

## Which repository do I need?

| Component | Responsibility |
| --- | --- |
| [Upstream AROS](https://github.com/aros-development-team/AROS) | Supplies the operating-system source and build rules, used unmodified at an exact commit. A fix that upstream has not merged yet can be applied from a digest-bound source overlay to a private copy; none is in use at the moment. |
| [`aros-tools`](https://github.com/metaneutrons/aros-tools) | Supplies the `aros` command to build, install, and verify a toolchain. |
| **This repository** | Pins the producer inputs, runs independent build and compatibility checks, and publishes measured archives. |

The producer runs a verified, pinned `aros-tools` executable against exact
AROS and `aros-tools` source revisions. A new CLI version does not
automatically publish new toolchains. Consumer locks change only through a
separate reviewed update.

The next compiler/SDK generation is being qualified through the existing
workflow's [non-publishing V2 diagnostic](toolchains/compiler-sdk-ci-v2.md).
Its development runtime and Actions artifacts are not release evidence.

## Install from a reviewed AROS checkout

Install `aros-tools`, then run these commands inside an AROS checkout with a
reviewed toolchain lock:

```console
aros toolchain list
aros toolchain install --preset pc-x86_64
aros toolchain verify --preset pc-x86_64
aros toolchain path --preset pc-x86_64
```

Use `arm-raspi` or `rpi-aarch64` in place of `pc-x86_64` when the lock enables
that profile on your host. A pristine upstream checkout has no release lock;
the [upstream AROS guide](https://aros.metaneutrons.cc/aros-tools/workflows/upstream-aros/)
explains how to build an explicit local toolchain instead.

`aros-tools` selects the declared host and profile, checks the archive and
manifest, and verifies the installed prefix. An unpinned “latest” download or
an Actions artifact is not a substitute for the checkout's lock.

## Release matrix

macOS Intel is not a release host. Releases are qualified for
Linux x86-64, Linux AArch64 and macOS AArch64 hosts. The published index and
consumer lock determine actual availability; a checkout does not necessarily
enable every host and profile. Each release records its exact assets,
checksums, SBOMs, and provenance.

Each archive contains the host-native compiler tools (GCC and binutils, or Clang
and LLD), the AROS collector, C++ runtimes, and a machine-readable manifest. Every target also has a C/C++ SDK
(`aros-sdk-*.tar.xz`), built from the same upstream AROS commit. An SDK belongs
to the compiler family in its name, because the two use different C++ libraries.
Pass its `sdk`
directory to the compiler as `--sysroot`, together with the options that
`release-index.json` lists as `compiler_flags` for that SDK. AROS itself is built
with them; the 32-bit ARM compiler defaults to another float ABI and does not
link without them. None of these archives is a bootable image.

| Compiler package | SDK | Triple |
| --- | --- | --- |
| `pc-x86_64` | `pc-x86_64` | `x86_64-aros` |
| `rpi-aarch64` | `raspi-aarch64` | `aarch64-aros` |
| `arm-raspi` | `raspi-armhf` | `arm-aros` |
| `rv32-esp32p4` | `esp32p4-riscv` | `riscv-aros` |

The GNU programs start with the triple, for example `x86_64-aros-gcc`. LLVM has
one `bin/clang` and `bin/clang++`. The target is part of `compiler_flags`, except for
`arm-raspi`, whose compiler defaults to `arm-unknown-aros`.

## How a release is made

[Release Please](https://github.com/googleapis/release-please-action) prepares
the version and changelog pull request. It never creates a tag or publishes a
GitHub Release. A release takes two workflow runs on `main`:

1. `toolchain-compilers-v2.yml` builds every compiler twice in separate jobs,
   compares the packages byte for byte and signs the result.
2. `toolchain-publish.yml`, given the ID of that run, verifies the signature,
   takes over the packages unchanged, builds every SDK twice with upstream's own
   `make sdk`, adds the corresponding source and signs everything. With
   `release` selected it creates a draft for the version in `version.txt`. The
   job that tags and publishes the draft waits for the maintainer's approval in
   the `release` environment.

Without `release` the second run checks everything and publishes nothing. The
compiler artifacts expire after 14 days, so publish within that time. See the
[compiler and SDK qualification](toolchains/compiler-sdk-ci-v2.md) for the
compiler stages and the separate engine-built SDK qualification.

Stable tags use `vMAJOR.MINOR.PATCH`; candidates use
`vMAJOR.MINOR.PATCH-rc.N`. Product version `v0.1.0` and artifact schema
`v1` describe different things. A published release is immutable; a correction
needs a new version.
The GitHub display title is `AROS Toolchains <tag>` (for example,
`AROS Toolchains v0.1.4`); the title is presentation only and never changes
the immutable tag, asset names, checksums, or provenance.
See the [producer contract](toolchains/README.md) for the gates.

## Contributing

Changes to AROS source semantics belong in upstream AROS; changes to the
`aros` CLI belong in `aros-tools`. Contribute here when the release recipe,
locked inputs, compatibility evidence or publication policy needs to change.

Pull requests run the producer contract suite. To run it locally, supply a
checkout matching the pinned AROS source contract:

```console
AROS_TEST_SOURCE_ROOT=/absolute/path/to/AROS \
AROS_TEST_V2_SOURCE_ROOT=/absolute/path/to/AROS \
  scripts/toolchain/tests/test-producer.sh
```

This offline suite checks producer contracts. It does not run the costly
compiler matrix; that is dispatched before a release. Source locks, profiles,
and schemas live in [`toolchains/`](toolchains/README.md); workflows and
contract tests live in [`.github/workflows/`](.github/workflows/ci.yml) and
[`scripts/toolchain/`](scripts/toolchain/).

## License

This repository contains the [AROS Public License 1.1](LICENSE). Consult the
licenses recorded in each release's SPDX SBOM for its included components.

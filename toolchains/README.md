# AROS toolchain release contract

This directory defines the immutable inputs and target profiles used by the
GitHub toolchain producer. The verified `aros-tools` CLI drives the upstream
AROS contract (`configure` followed by `make crosstools`); it is not a second
toolchain implementation.

## Trust and bootstrap

The [compiler/SDK V2 qualification](compiler-sdk-ci-v2.md) is the only
producer pipeline. The legacy V1 pipeline was removed on 2026-12-08. Tag
publication remains blocked during the V2 migration. The published runtime lock
is unchanged.

The [staged GNU RV32 inputs](gnu-rv32-inputs.md) preserve the measured source
closure and RV32-only target scope for the next compiler-family integration.
They are selected by the manual V2 diagnostic, not by a publication workflow.

The [V2 scheduling boundary](release-matrix-v2.md) derives runner and A/B job
matrices from the native release-input plan without a second target list. Its
offline tests do not activate the mixed-family release workflow.

`aros-tools-runtime-v1.json` is the bootstrap lock for the producer runtime.
It records the immutable GitHub Release ID, annotated tag object, peeled source
commit and tree, signer workflow identity, certificate issuer, and the exact
Linux x86_64, Linux AArch64 and macOS AArch64 archive/manifest/Sigstore bundle
closures. Before a workflow consumes one executable, the materialiser checks
the immutable release metadata, all asset sizes and digests, the remote
annotated tag and source tree, two Sigstore bundles, GitHub attestations, the
signed archive manifest and its complete ten-file inventory. It then extracts
only that closure. The lock is committed source material and therefore covered
by the producer tag provenance; its source commit and tree are recorded in the
recipe as `tools_commit` and `tools_tree`.

The release lock selects `aros-tools` v0.6.15. The workflow materialises the
host-matched signed binary for CLI execution and separately checks out the exact
locked source commit and Git tree. That source checkout supplies the native
source/collector code and Cargo metadata; it is verified clean and is never
silently replaced by a branch or by the executable archive.

## Producer pipeline

The producer is the V2 path in `toolchain-release.yml` (modes `qualify-v2`,
`qualify-v2-split` and `qualify-v2-full`), together with
`toolchain-compilers-v2.yml`, `toolchain-sdk-v2.yml` and
`toolchain-v2-inputs.yml`. The
[compiler and SDK diagnostic](compiler-sdk-ci-v2.md) describes its stages. It
builds from pristine upstream AROS with the verified pinned `aros-tools`
runtime. The LLVM 11 producer (`produce` and `recover` modes, source lock,
compatibility-ports closure, comparison and draft-release jobs) was removed on
2026-12-08.

## Published archive contract

- A stable asset has the native upstream `CROSSTOOLSDIR` layout.
- The v1 asset name is canonical and machine-readable:
  `aros-toolchain-v1-llvm<version>-<host>-<target-profile>.tar.xz`.
- The compiler contains no functional build-prefix dependency.
- Consumers provide their current AROS Developer directory as `--sysroot`.
- Every archive contains `toolchain/toolchain-manifest.json` with numeric
  `schema: 1`. Its required consumer contract is `release_id`, `host`,
  `target_profile`, `target_triple`, and `tree_sha256`; `llvm_version` and
  producer evidence are additive metadata.
- GitHub caches and workflow artifacts are transport/acceleration only; they
  are not trusted release channels.

Each published v1 release carries `toolchain-index-v1.json`. It deliberately
uses the same numeric-schema artifact contract as `aros-cli`: the release base
URL, archive and tree digests, extraction depth, capabilities expressed as
required paths, and host/profile/triple identity.


### Provenance boundary

The pre-attestation `SHA256SUMS` inventory lists the payload, manifest, SBOM,
support, and index subjects signed by GitHub/Sigstore. The final inventory
then adds `toolchain-provenance.sigstore.json` and checksums that retained bundle
as a further subject. A signature cannot safely include its own bundle without a
recursive hash dependency. The workflows therefore verify the signed
pre-attestation inventory offline with
`scripts/toolchain/verify-provenance-attestation.sh`; the final inventory binds
the bundle itself. Reviewers use the same two-layer check rather than treating
the final `SHA256SUMS` file as an attestation subject.

The verifier also accepts the exact run ID and attempt. It checks
`runInvocationURI` in every **verified certificate**, not in a
workflow-controlled provenance predicate. The selectors are optional only for
historical offline inventory verification, and a partial pair is rejected.
This run-level signature check does not establish an individual build job,
artifact upload or independent A/B execution. Those owning-job joins remain
separate requirements for compiler-family release integration.

The [owning-job artifact transport probe](artifact-origin.md) checks that
separate boundary without building compilers or publishing. It is disabled in
normal CI and is not yet part of the release workflow.

Published release assets and version-specific evidence remain available on the
[GitHub Releases page](https://github.com/metaneutrons/aros-toolchains/releases).

`tree_sha256` is the SHA-256 of the canonical payload inventory, not of the
compressed archive. The producer walks every payload entry in path order,
including directories, but excludes `toolchain-manifest.json`. Each entry is
serialized as sorted-key compact JSON followed by one newline and fed to the
digest in that order. Entries record the normalized mode and type; files also
record size and SHA-256, while symlinks record their relative target. This
makes the digest independent of archive compression and lets consumers keep
installation-completion markers outside the payload directory.
`tree-digest-v1.fixture.json` is the shared cross-language known-answer vector;
it intentionally covers directories, a file, a relative symlink, and UTF-8
paths.

The v1 archive format covers Linux x86_64/aarch64 and macOS x86_64/aarch64
hosts for `pc-x86_64`, `arm-raspi` (`raspi-armhf` upstream), and `rpi-aarch64`.
New releases qualify Linux x86_64/aarch64 and macOS aarch64 only. Any future
macOS Intel reinstatement requires a separately approved issue and a complete
three-profile A/B qualification.

## Release trigger policy

A new `aros-toolchains` release is not created automatically when
`aros-tools` releases. Release Please prepares a version and changelog pull
request; it cannot create the tag or GitHub Release. After that PR is merged,
`toolchain-publish.yml` creates the annotated tag `vMAJOR.MINOR.PATCH` for the
version in `version.txt` once the maintainer approves the draft.

The tag is the product version. The `v1` in archive names and numeric schema
`1` identify separate artifact formats. Before product version 1.0,
incompatible changes and compatible new capabilities bump the minor version;
fixes bump the patch version. Never retarget or reuse a tag.

Release inputs include:

- the pinned upstream AROS source;
- `aros-tools-runtime-v1.json` or a security-required runtime rebuild;
- source locks, profiles, producer/packaging code, or release policy.

Documentation-only changes and ordinary `aros-tools` releases do not warrant
the expensive matrix. `toolchain-publish.yml` makes a release from a successful
`toolchain-compilers-v2.yml` run; see [How a release is
made](../README.md#how-a-release-is-made). A tag starts no workflow. The
[protected V2 release-start design](release-start-v2.md) is not in use.

The SDK of a release comes from upstream's `make sdk`, built twice at different
paths. `upstream-sdk-sources.json` locks the three inputs that the compiler source
lock lacks. The build may not fetch anything else. The packed SDK differs from
upstream's Developer directory in two points: genmodule's "generated from"
comments name their input relative to the source tree, and libtool `.la` files
are left out.

The SDK also gets AROS's own licence files and, in `licenses/`, those of the
third-party code. `licenses` in `upstream-sdk-sources.json` names the files in
each source archive; a source that does not reach the SDK is listed in
`not_in_sdk`, one that only some targets use in `only_in_sdk`. A new or renamed source fails the build until it is in one of
them. `licenses/README.md` also says which sources AROS patches.

Manual `workflow_dispatch` runs use the modes `qualify-v2`,
`qualify-v2-split` and `qualify-v2-full`. `scope=linux-x86_64` and
`scope=macos-aarch64` select one host tier for the first two modes;
`scope=full` requires `qualify-v2-full`. These runs never publish. A published
release is corrected under a new version, never by retargeting its tag or
replacing assets.

## Locked CMake C++ consumer contract

A release prefix is a compiler/runtime distribution, not a copy of an AROS
Developer sysroot.  A locked CMake consumer creates its own Developer tree and
uses the prefix compiler only to compile target sources.  Its C++ *partial*
links deliberately invoke the prefix's `ld.lld` directly with that Developer
tree as `--sysroot`, the consumer-produced `cxx-startup.o`, and exactly these
prefix-owned archives in one linker group:

- `libc++.a`
- `libc++abi.a`
- `libunwind.a`
- the target-specific `libclang_rt.builtins-*.a`

This partial-link path remains intentionally independent of the host `PATH`.
It is the correct path for CMake modules such as Mesa's `alwayscxxlink=yes`
targets and is separate from the final-link collector contract below.

## Standalone final links and application SDK boundary

Every release ships the Rust `aros-collect` implementation and relative
`collect-aros` aliases next to Clang and LLD. The `pc-x86_64` profile also
ships `collect-aros32`. The collector locates only sibling `ld.lld` and
`llvm-strip`; it does not consult `PATH`, `COMPILER_PATH`, or a producer-local
prefix. Target libraries are resolved from the absolute Developer directory
that the caller supplies with `--sysroot` (`lib32` for `collect-aros32`). A
library-free compiler capability probe may omit the sysroot, matching upstream
AROS configure ordering; any collector-discovered target input still requires
it explicitly.

The collector preserves the upstream AROS two-pass final-link contract:
symbol-set and library-requirement publication, the conditional
`__cxa_pure_virtual`/pthread inputs, unresolved-symbol auditing, AROS ELF ABI
marking, and atomic output replacement. Release compatibility probes invoke
the packaged `clang` and `clang++` with a poisoned `PATH`, verify the resulting
structure and ABI, and exercise both x86-64 and i386 for `pc-x86_64`.

The release prefix is still a compiler/runtime distribution, not a complete
application SDK. Cross-developing an application therefore requires a
matching, separately produced Developer sysroot. A future `aros-cli`
application workflow should consume two immutable artifacts: this host/profile
toolchain and an upstream-compatible target SDK/sysroot. Keeping those
artifacts separate lets applications select or update an AROS system contract
without rebuilding the host compiler and lets SDKs of different AROS revisions
coexist.

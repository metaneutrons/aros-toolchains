# Chromium zlib source seed

`chromium-zlib-2b1b62fe.tar.gz` is the canonical snapshot of `third_party/zlib`
at Chromium commit `2b1b62fed03e8b8a64ea39a96d5cc74cd10e2429`, the revision
selected by AROS-NX pull request 120. Its exact size (3261973 bytes) and
SHA-256 (`3d56d66841a3380102abc6883fac7f756658417a9e6bc64af32a25aa57c3aeb6`)
are declared in `toolchains/compatibility-ports-sdk-v3.json`. It was fetched
with `aros cache sources fetch` from that source's `product-sources.plan.json`,
which verifies and canonicalizes the Gitiles response, and then re-checked with
`shasum`. The earlier `da752eb2` seed was removed on 2026-12-08 together with the
V1 pipeline.

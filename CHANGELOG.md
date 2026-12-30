# Changelog

## [0.5.0](https://github.com/metaneutrons/aros-toolchains/compare/v0.4.0...v0.5.0) (2026-12-30)


### Features

* **runtime:** accept the third-party notices in aros-tools releases ([#208](https://github.com/metaneutrons/aros-toolchains/issues/208)) ([52876a9](https://github.com/metaneutrons/aros-toolchains/commit/52876a9376ccd8eed3ff6c4080de09085399eba4))

## [0.4.0](https://github.com/metaneutrons/aros-toolchains/compare/v0.3.0...v0.4.0) (2026-12-28)


### Features

* **toolchain:** build LLVM 23.1.0 compilers and SDKs from upstream AROS ([#203](https://github.com/metaneutrons/aros-toolchains/issues/203)) ([7b69df3](https://github.com/metaneutrons/aros-toolchains/commit/7b69df3e0f86b0aa365fbadaae6120a5de170249))


### Bug Fixes

* **toolchain:** let GNU and LLVM groups share target profiles ([#205](https://github.com/metaneutrons/aros-toolchains/issues/205)) ([99a8247](https://github.com/metaneutrons/aros-toolchains/commit/99a824722706b1b86d492238ead2b503731d39fb))

## [0.3.0](https://github.com/metaneutrons/aros-toolchains/compare/v0.2.0...v0.3.0) (2026-12-27)


### Features

* **release:** build the SDK for every compiler target ([#202](https://github.com/metaneutrons/aros-toolchains/issues/202)) ([dd3d820](https://github.com/metaneutrons/aros-toolchains/commit/dd3d820feacce2de9a89d513b8562eadcc517d25))


### Bug Fixes

* **release:** add third-party licences and a change notice to the SDK ([#199](https://github.com/metaneutrons/aros-toolchains/issues/199)) ([91522be](https://github.com/metaneutrons/aros-toolchains/commit/91522be4862d83062670b41507b0f4e5eefd77bf))

## [0.2.0](https://github.com/metaneutrons/aros-toolchains/compare/v0.1.4...v0.2.0) (2026-12-22)


### Features

* add protected compiler and SDK start components ([#73](https://github.com/metaneutrons/aros-toolchains/issues/73)) ([7552586](https://github.com/metaneutrons/aros-toolchains/commit/7552586a79512631c00f4a0d244bbb2204f5d1bf))
* **audit:** verify isolated V2 releases without mutation ([edc2305](https://github.com/metaneutrons/aros-toolchains/commit/edc23050ccc1d40fe2dbc3d822532608961d359d))
* **audit:** verify isolated V2 releases without mutation ([#58](https://github.com/metaneutrons/aros-toolchains/issues/58)) ([13b2c67](https://github.com/metaneutrons/aros-toolchains/commit/13b2c671be887b7aa807db567f48a6afd77f7517))
* authenticate the protected release dispatcher identity ([#74](https://github.com/metaneutrons/aros-toolchains/issues/74)) ([dbd0635](https://github.com/metaneutrons/aros-toolchains/commit/dbd06357cc42997c81ff71cc032a35252c28eb01))
* **ci:** accept the dispatcher's tag-ref dispatch in the route selector ([#129](https://github.com/metaneutrons/aros-toolchains/issues/129)) ([5c73ea0](https://github.com/metaneutrons/aros-toolchains/commit/5c73ea01c5d1fa950bbb0a1f9917f4e2bca009c3))
* **ci:** add an owner-only local SDK determinism loop for the aros-local runners ([#144](https://github.com/metaneutrons/aros-toolchains/issues/144)) ([65aa928](https://github.com/metaneutrons/aros-toolchains/commit/65aa928eda61626c8e5bcc12f2a44ecbb27fa6f3))
* **ci:** add the compiler qualification workflow with a signed run manifest ([#174](https://github.com/metaneutrons/aros-toolchains/issues/174)) ([85f4ead](https://github.com/metaneutrons/aros-toolchains/commit/85f4eadc5d450d6495aeee24f12f9226d8da4299))
* **ci:** add the qualify-v2-split mode and gate the owner readback on the full scope ([#125](https://github.com/metaneutrons/aros-toolchains/issues/125)) ([c674480](https://github.com/metaneutrons/aros-toolchains/commit/c67448067362e909cfe7fcc21b82eb8ac9bed6b1))
* **ci:** allow the macos-aarch64 scope in the non-publishing qualify-v2 modes ([#145](https://github.com/metaneutrons/aros-toolchains/issues/145)) ([ac44c69](https://github.com/metaneutrons/aros-toolchains/commit/ac44c692286b8a0d50453e3b0b7c22b9c74e9e37))
* **ci:** authenticate claimed candidates with both signatures ([8ceb17a](https://github.com/metaneutrons/aros-toolchains/commit/8ceb17a711194eef2b329f797f760635cc452509))
* **ci:** authenticate native dispatch binding signatures ([7f2710a](https://github.com/metaneutrons/aros-toolchains/commit/7f2710a027c1f0ad22a5e4bf554a19f9b0c79eb2))
* **ci:** bind artifacts to exact owning jobs and run attempts ([#19](https://github.com/metaneutrons/aros-toolchains/issues/19)) ([a0fc297](https://github.com/metaneutrons/aros-toolchains/commit/a0fc2971414f27f34b3f79975fdd12389d33c04a))
* **ci:** bind dispatch payloads to the confirmed native run ([753c642](https://github.com/metaneutrons/aros-toolchains/commit/753c642c1310f938571f5116e3a2bb279c8ff36a))
* **ci:** derive host-independent SDK selections from native release plans ([c4cba56](https://github.com/metaneutrons/aros-toolchains/commit/c4cba5674dc4bb1f4252a3b75e89104150263097))
* **ci:** observe SDK reuse and target ABI across qualified runs ([#178](https://github.com/metaneutrons/aros-toolchains/issues/178)) ([3d871f1](https://github.com/metaneutrons/aros-toolchains/commit/3d871f1c8a22970d0ec83579f7036e8ea59f7187))
* **ci:** preflight selected native hosts before compiler fan-out ([38314fb](https://github.com/metaneutrons/aros-toolchains/commit/38314fbfb488c0240f7ae936795b6ba4efa097b1))
* **ci:** prepare authenticated tag-bound V2 compiler and SDK candidates ([#59](https://github.com/metaneutrons/aros-toolchains/issues/59)) ([71367c7](https://github.com/metaneutrons/aros-toolchains/commit/71367c709e9e67f7e8096cb3867955daadb090e5))
* **ci:** qualify SDKs from a signed compiler run manifest ([#177](https://github.com/metaneutrons/aros-toolchains/issues/177)) ([d38ea94](https://github.com/metaneutrons/aros-toolchains/commit/d38ea947400f5a3c93f8c5d8dff81004f4fc7a58))
* **ci:** qualify the complete native compiler and SDK diagnostic matrix ([7a7c196](https://github.com/metaneutrons/aros-toolchains/commit/7a7c196bb33a6e4a8cab304d1752b42021958cf0))
* **ci:** record and attest complete tag-bound V2 qualification ([#60](https://github.com/metaneutrons/aros-toolchains/issues/60)) ([142b02d](https://github.com/metaneutrons/aros-toolchains/commit/142b02d805ad910d6e3d81e77fd64136b5d23328))
* **ci:** retain bounded protected-start transport bytes ([4b18f4d](https://github.com/metaneutrons/aros-toolchains/commit/4b18f4dc1735d9677782505f7f237f6f9c64a048))
* **ci:** retain independently selected release transport ([1c88778](https://github.com/metaneutrons/aros-toolchains/commit/1c88778522d324c010e0400cf850cd017b18e714))
* **ci:** retain signed SDK owning-job artifacts ([e7d6907](https://github.com/metaneutrons/aros-toolchains/commit/e7d6907e354630238d1a4263192c4cf39d96cc90))
* **ci:** separate native compiler owners from SDK qualification ([606656f](https://github.com/metaneutrons/aros-toolchains/commit/606656fc35df52dedb1ea9883957adf3c1417d68))
* **ci:** stage repository-backed protected-start caller ([53592ef](https://github.com/metaneutrons/aros-toolchains/commit/53592efea23055d4d7b353508843825b8974ab39))
* **ci:** verify native candidate execution identity ([f174802](https://github.com/metaneutrons/aros-toolchains/commit/f174802d026243bdf766d73a0ed1f84a6ce338a1))
* **ci:** verify signed starts after selected claim upload ([e63518d](https://github.com/metaneutrons/aros-toolchains/commit/e63518d98a90f0d10fbcc065bd601d83c4f99cb2))
* **qualification:** record complete V2 release evidence ([#56](https://github.com/metaneutrons/aros-toolchains/issues/56)) ([8631f83](https://github.com/metaneutrons/aros-toolchains/commit/8631f830c8c2a3f70d412505be91c742ebd32bf8))
* **recovery:** prepare independently observed V2 requests ([7b87188](https://github.com/metaneutrons/aros-toolchains/commit/7b8718882ad39660daf58647587c4866a85c80b4))
* **recovery:** prepare independently observed V2 requests ([#57](https://github.com/metaneutrons/aros-toolchains/issues/57)) ([ae50a7a](https://github.com/metaneutrons/aros-toolchains/commit/ae50a7a03d0b771cfa352687f788145802eb5e30))
* **release:** accept the count-only bypass view of the job token ([#127](https://github.com/metaneutrons/aros-toolchains/issues/127)) ([1491156](https://github.com/metaneutrons/aros-toolchains/commit/1491156f35bf790f8ab2d46740503ee530e173db))
* **release:** add protected compiler and SDK candidate controller ([#80](https://github.com/metaneutrons/aros-toolchains/issues/80)) ([3d6d289](https://github.com/metaneutrons/aros-toolchains/commit/3d6d289f28b10bc4ead2d18f9882de4bc9a85268))
* **release:** add the inactive protected dispatch template and its static policy test ([#130](https://github.com/metaneutrons/aros-toolchains/issues/130)) ([0521521](https://github.com/metaneutrons/aros-toolchains/commit/0521521e4a69623dd534ab46966c779ad72a3b0c))
* **release:** admit exactly the release tag App as sole ruleset bypass actor ([#123](https://github.com/metaneutrons/aros-toolchains/issues/123)) ([39fa023](https://github.com/metaneutrons/aros-toolchains/commit/39fa023f242a1eacdd1043f17485d47979d4a2ae))
* **release:** authenticate original dispatcher claim signatures ([#79](https://github.com/metaneutrons/aros-toolchains/issues/79)) ([7608cc2](https://github.com/metaneutrons/aros-toolchains/commit/7608cc24ba0d9d3157cc1afc1afe0233b5382229))
* **release:** derive protected draft configuration from committed strategy ([#69](https://github.com/metaneutrons/aros-toolchains/issues/69)) ([05e8e80](https://github.com/metaneutrons/aros-toolchains/commit/05e8e80d165825656f8ed1d4571b14c4790ff5b1))
* **release:** expose bounded protected-start record construction ([#76](https://github.com/metaneutrons/aros-toolchains/issues/76)) ([55119b0](https://github.com/metaneutrons/aros-toolchains/commit/55119b0358f7b32d8884d1e974dfc581901165db))
* **release:** publish compilers and a pc-x86_64 SDK from upstream make sdk ([#194](https://github.com/metaneutrons/aros-toolchains/issues/194)) ([408bb5f](https://github.com/metaneutrons/aros-toolchains/commit/408bb5f5a1f0b18b239b5c7d2a26c690ca2e7131))
* **sdk:** declare the LLVM 23.1.0 source lock ([#101](https://github.com/metaneutrons/aros-toolchains/issues/101)) ([472a2ae](https://github.com/metaneutrons/aros-toolchains/commit/472a2aec3386dd66b193bc84e2f6889cc2f0f598))
* **toolchain:** assemble the release candidate from separate compiler and SDK runs ([#172](https://github.com/metaneutrons/aros-toolchains/issues/172)) ([1d1485d](https://github.com/metaneutrons/aros-toolchains/commit/1d1485dc254e8b308ec392437509111b2203a690))
* **toolchain:** authenticate and read compiler run manifests for SDK consumers ([#176](https://github.com/metaneutrons/aros-toolchains/issues/176)) ([25e61be](https://github.com/metaneutrons/aros-toolchains/commit/25e61be2903d5af77ad88cf88833001549abcfcd))
* **toolchain:** build the GNU rv32 compiler from upstream AROS ([#183](https://github.com/metaneutrons/aros-toolchains/issues/183)) ([f05c87b](https://github.com/metaneutrons/aros-toolchains/commit/f05c87bae69ad432cf84a1f2944e5d3e30aa967e))
* **toolchain:** compute the deny-by-default compiler input closure ([#169](https://github.com/metaneutrons/aros-toolchains/issues/169)) ([a57d844](https://github.com/metaneutrons/aros-toolchains/commit/a57d844e12602b42746efb4b31c2b053b9605430))
* **toolchain:** follow the native plan's SDK generation lanes and lock aros-tools 0.6.15 ([#139](https://github.com/metaneutrons/aros-toolchains/issues/139)) ([2b43ed5](https://github.com/metaneutrons/aros-toolchains/commit/2b43ed5648e3fcbe44a4104a51ba46301300d1f3))
* **toolchain:** qualify GNU compilers for all four targets ([#189](https://github.com/metaneutrons/aros-toolchains/issues/189)) ([3f790e8](https://github.com/metaneutrons/aros-toolchains/commit/3f790e826d054616f866a0174b08ce36d6b585c4))
* **toolchains:** assemble combined compiler and SDK release candidates ([7aa4cfa](https://github.com/metaneutrons/aros-toolchains/commit/7aa4cfa02c7d89281d23c6e39470930bea4c7434))
* **toolchains:** assemble verified compiler and SDK package candidates ([2e91259](https://github.com/metaneutrons/aros-toolchains/commit/2e91259a447d399b61553f448473905cf2a173ab))
* **toolchains:** authenticate native lane transport before package admission ([2161f88](https://github.com/metaneutrons/aros-toolchains/commit/2161f88037f328044d0a435d0f19e697474e15df))
* **toolchains:** authenticate SDK owning-job readback ([2824e54](https://github.com/metaneutrons/aros-toolchains/commit/2824e5498e06dd3652a4d5b45bd7744459104978))
* **toolchains:** bind required compiler payload policy before qualification ([e33aba8](https://github.com/metaneutrons/aros-toolchains/commit/e33aba86c076f130af90dbec1ef16787902fa267))
* **toolchains:** bind SDK index inputs to original owner payloads ([7940d3c](https://github.com/metaneutrons/aros-toolchains/commit/7940d3cae3152773b75ef4dbf1512320f9a3b63d))
* **toolchains:** bind SDK transport to independently selected owner roles ([4986a41](https://github.com/metaneutrons/aros-toolchains/commit/4986a414f224cce00481917e4a60554a5d713331))
* **toolchains:** collect complete compiler original-owner readbacks ([66fd41f](https://github.com/metaneutrons/aros-toolchains/commit/66fd41ffa6c3db9280feb1b3ffbe927dc7d1c273))
* **toolchains:** collect complete SDK original-owner readbacks ([196ca1d](https://github.com/metaneutrons/aros-toolchains/commit/196ca1d01b7a18dd539e12d8518cb6e821fbfebb))
* **toolchain:** select release evidence from a separate compiler run ([#171](https://github.com/metaneutrons/aros-toolchains/issues/171)) ([32914b7](https://github.com/metaneutrons/aros-toolchains/commit/32914b7b47d218f704371468dbc0a78682d41c2c))
* **toolchains:** integrate compiler and SDK V2 qualification pipeline ([#52](https://github.com/metaneutrons/aros-toolchains/issues/52)) ([54886a8](https://github.com/metaneutrons/aros-toolchains/commit/54886a840dc000b890202022d193691b14c6da5d))
* **toolchains:** integrate signed compiler and SDK diagnostic qualification ([515e427](https://github.com/metaneutrons/aros-toolchains/commit/515e42700b987bbfc8298d014f43688ac50a9300))
* **toolchains:** qualify signed compiler and SDK diagnostic candidates ([dd84c55](https://github.com/metaneutrons/aros-toolchains/commit/dd84c55b32c47b33151ed4a1a3b0a227f36e7598))
* **toolchains:** read back retained SDK owning-job payloads ([8e2d3ae](https://github.com/metaneutrons/aros-toolchains/commit/8e2d3aeea8b7cd04e661299b3425deb8283f0b47))
* **toolchains:** record complete tagged V2 qualification ([2ec821c](https://github.com/metaneutrons/aros-toolchains/commit/2ec821c5738228fbfd6ef5d3c7224cc7d1d6d8d6))
* **toolchains:** retain authenticated artifact transport for native readers ([b7bd912](https://github.com/metaneutrons/aros-toolchains/commit/b7bd9123d188f77b356ad25769464b0a8101061c))
* **toolchains:** select original job artifacts from independent provider criteria ([d37c0bc](https://github.com/metaneutrons/aros-toolchains/commit/d37c0bcf43e1439653511d5aec11f86542c30f81))
* **toolchain:** stage the release tag App token step in the protected start template ([#135](https://github.com/metaneutrons/aros-toolchains/issues/135)) ([dea0574](https://github.com/metaneutrons/aros-toolchains/commit/dea0574f057c1085c062edf306db9f4450bb29ea))


### Bug Fixes

* **ci:** add pkg-config to the local Linux runner image ([#153](https://github.com/metaneutrons/aros-toolchains/issues/153)) ([53eefef](https://github.com/metaneutrons/aros-toolchains/commit/53eefefc9129fb942ce28c5fcfe0fb2be53f91df))
* **ci:** align native Rust with the aros-tools 0.6.23 source pin ([#191](https://github.com/metaneutrons/aros-toolchains/issues/191)) ([53f269b](https://github.com/metaneutrons/aros-toolchains/commit/53f269b16093875e8d692c4811077626e32d7176))
* **ci:** bake a pinned rustup into the local Linux runner image ([#151](https://github.com/metaneutrons/aros-toolchains/issues/151)) ([d01c88b](https://github.com/metaneutrons/aros-toolchains/commit/d01c88b17d8c49d3c142c75210e78150e58e6d28))
* **ci:** bind SDK diagnostics to the refreshed RV32 source seal ([52e245c](https://github.com/metaneutrons/aros-toolchains/commit/52e245c8bcb8b87a90fb33aa435349bcb4c5d32b))
* **ci:** build the runner image's Git without its optional Rust code ([#152](https://github.com/metaneutrons/aros-toolchains/issues/152)) ([4c90565](https://github.com/metaneutrons/aros-toolchains/commit/4c90565ee23a17e54ef8d1f00c89372c27d7e4df))
* **ci:** close LLVM host Python inputs for native qualification ([#86](https://github.com/metaneutrons/aros-toolchains/issues/86)) ([da4f465](https://github.com/metaneutrons/aros-toolchains/commit/da4f465d62b4b85ff022ed83726de2eea9d7efc2))
* **ci:** default the runner network subnet ([#156](https://github.com/metaneutrons/aros-toolchains/issues/156)) ([f6c1b7d](https://github.com/metaneutrons/aros-toolchains/commit/f6c1b7ded1e70057b44ff20f2b8149647654443c))
* **ci:** distinguish native recipe self-digests from raw document hashes ([2da918a](https://github.com/metaneutrons/aros-toolchains/commit/2da918a535a15a1bef4f8323bb353a7d75deff59))
* **ci:** drop the APT source isolation from the local SDK loop ([#149](https://github.com/metaneutrons/aros-toolchains/issues/149)) ([697c84c](https://github.com/metaneutrons/aros-toolchains/commit/697c84ce59728c90190caba9ec4a2c67e87c02ec))
* **ci:** gate full compiler and SDK qualification on exact source inputs ([#81](https://github.com/metaneutrons/aros-toolchains/issues/81)) ([a652af8](https://github.com/metaneutrons/aros-toolchains/commit/a652af8c5632f380da04642678f3b0c7d07f2093))
* **ci:** keep the local actions in the workspace until the post steps ran ([#154](https://github.com/metaneutrons/aros-toolchains/issues/154)) ([b061c03](https://github.com/metaneutrons/aros-toolchains/commit/b061c039ed0ce2528da3f42468e6b91317fd5dde))
* **ci:** let the local SDK loop name the installed LLVM prefix ([#150](https://github.com/metaneutrons/aros-toolchains/issues/150)) ([ea03b28](https://github.com/metaneutrons/aros-toolchains/commit/ea03b2860121ababb75b16fac5b21934bf225f3d))
* **ci:** pin corrected Darwin and Mesa diagnostic source ([0ce38f3](https://github.com/metaneutrons/aros-toolchains/commit/0ce38f3fc54f2badf58a60a802bbf38606394c66))
* **ci:** pin the runner network subnet ([#155](https://github.com/metaneutrons/aros-toolchains/issues/155)) ([2bb0399](https://github.com/metaneutrons/aros-toolchains/commit/2bb0399ee96dcf1bcbc49a601c14f8af80cb4557))
* **ci:** pin verified Mesa transport fallback source ([cc25ea0](https://github.com/metaneutrons/aros-toolchains/commit/cc25ea0cb3786b83e693957e9fe0b8e64ffcdc84))
* **ci:** prepare Cargo caches on their native hosts ([#83](https://github.com/metaneutrons/aros-toolchains/issues/83)) ([6319930](https://github.com/metaneutrons/aros-toolchains/commit/6319930cfd9a9297499880c55ef236017fef00d2))
* **ci:** preserve verified cache modes across artifact transport ([06f5909](https://github.com/metaneutrons/aros-toolchains/commit/06f59094cf9139db41b91423b8c813ad8fcfcbab))
* **ci:** queue the single-host qualify-v2 diagnostics per host scope ([#146](https://github.com/metaneutrons/aros-toolchains/issues/146)) ([2b1a280](https://github.com/metaneutrons/aros-toolchains/commit/2b1a280cd8e14dbc8cb3459ef0916ef1fe748ee3))
* **ci:** resolve Darwin SDK host tool aliases ([febd894](https://github.com/metaneutrons/aros-toolchains/commit/febd8949ef0b8d4b06b2a91e8d945095b12c2727))
* **ci:** retain bounded SDK Autoconf failure logs ([3674cee](https://github.com/metaneutrons/aros-toolchains/commit/3674cee146fc74c4584713fd2e75717bb11ea38c))
* **ci:** retain exact GCC PCH checksum input diagnostics ([40d95ff](https://github.com/metaneutrons/aros-toolchains/commit/40d95ff9d1f386762b8df8a08b20df07ab06e211))
* **ci:** retain native compiler and SDK failure diagnostics ([0be6deb](https://github.com/metaneutrons/aros-toolchains/commit/0be6debe63f1fc67842b1b479fae1816186958ff))
* **ci:** retry rate-limited origin observations and name the HTTP status ([#158](https://github.com/metaneutrons/aros-toolchains/issues/158)) ([5d2c4ed](https://github.com/metaneutrons/aros-toolchains/commit/5d2c4ed1b302ed0dcf588ce3963ce428c0bce1cc))
* **ci:** retry transient 404s while recording an owner upload ([#179](https://github.com/metaneutrons/aros-toolchains/issues/179)) ([2c0e831](https://github.com/metaneutrons/aros-toolchains/commit/2c0e831b20a0b0d3e0ffe488c4aee314d49bff21))
* **ci:** scope manual compiler SDK diagnostics by validated group ([a08481a](https://github.com/metaneutrons/aros-toolchains/commit/a08481a615ada9794a5dd2d32a0a1abf501b7830))
* **ci:** select installed macOS LLVM tools before native builds ([cea2757](https://github.com/metaneutrons/aros-toolchains/commit/cea2757bcd4469f86135b6154320498c2384e408))
* **ci:** select LLVM 23 and the AROS-NX 120 source for the V2 diagnostic ([#102](https://github.com/metaneutrons/aros-toolchains/issues/102)) ([40ec5fd](https://github.com/metaneutrons/aros-toolchains/commit/40ec5fd4d0c4cb55cadf2037bf79290229705396))
* **ci:** separate GNU diagnostics from native compiler payloads ([fce1c62](https://github.com/metaneutrons/aros-toolchains/commit/fce1c62b741051a7ada2d964603d5c3e8edd5c4a))
* **ci:** stage the closed native compiler owner payload ([#84](https://github.com/metaneutrons/aros-toolchains/issues/84)) ([f3d402b](https://github.com/metaneutrons/aros-toolchains/commit/f3d402b1a3cbbaa6e37882a8a5025c7746d09165))
* pin qualified Mesa 26 source in toolchain producer ([f35ecea](https://github.com/metaneutrons/aros-toolchains/commit/f35ecea2918c8c8314bf6878b4401af6ae45132d))
* **provenance:** accept portable SDK subject names ([d0d5209](https://github.com/metaneutrons/aros-toolchains/commit/d0d520965aa1f152f2190d002c8efb3edc92faaa))
* **provenance:** accept portable SDK subject names ([#54](https://github.com/metaneutrons/aros-toolchains/issues/54)) ([79de2bb](https://github.com/metaneutrons/aros-toolchains/commit/79de2bb718eb38ccf67e0b4c70460c543cd71888))
* **provenance:** bind release signatures to exact run attempts ([#18](https://github.com/metaneutrons/aros-toolchains/issues/18)) ([fbdfa1b](https://github.com/metaneutrons/aros-toolchains/commit/fbdfa1b537863a676dfe5c456eb02e97c4caa01e))
* **release:** authenticate tag governance with the job token ([#75](https://github.com/metaneutrons/aros-toolchains/issues/75)) ([39f976c](https://github.com/metaneutrons/aros-toolchains/commit/39f976c284ea6aee0c56faabf48bde843c670305))
* **release:** bind artifact transport to actual provider events ([#70](https://github.com/metaneutrons/aros-toolchains/issues/70)) ([20b0e0c](https://github.com/metaneutrons/aros-toolchains/commit/20b0e0c0fb568a906bf85200d14878c636de32c9))
* **release:** bind candidate readback to actual provider attempts ([#72](https://github.com/metaneutrons/aros-toolchains/issues/72)) ([83ef2b9](https://github.com/metaneutrons/aros-toolchains/commit/83ef2b97be17306fd475da00ed7d889bad2829a1))
* **release:** bound V2 route identity subprocess output ([#64](https://github.com/metaneutrons/aros-toolchains/issues/64)) ([f702fa6](https://github.com/metaneutrons/aros-toolchains/commit/f702fa6a1176dd1974bdff44072c99a2524c1bfa))
* **release:** compose protected-start CI metadata reads ([#77](https://github.com/metaneutrons/aros-toolchains/issues/77)) ([2280e95](https://github.com/metaneutrons/aros-toolchains/commit/2280e952755db8a9f0b5c6e96fd3d312b2d2b30a))
* **release:** isolate verifier subprocess credentials ([#78](https://github.com/metaneutrons/aros-toolchains/issues/78)) ([647be7a](https://github.com/metaneutrons/aros-toolchains/commit/647be7aac254a60fd3c74fc4f84803abb55aa24b))
* **release:** make the SDK independent of the building account ([#197](https://github.com/metaneutrons/aros-toolchains/issues/197)) ([571a610](https://github.com/metaneutrons/aros-toolchains/commit/571a6106567b134c6d9c9badff02ebd8d37a2ae2))
* **release:** project compiler owners from observed run events ([#71](https://github.com/metaneutrons/aros-toolchains/issues/71)) ([3571284](https://github.com/metaneutrons/aros-toolchains/commit/357128446f19fad90efc98dbd9c73deeeae35772))
* **release:** reject inactive repositories before absence checks ([#68](https://github.com/metaneutrons/aros-toolchains/issues/68)) ([d7e79af](https://github.com/metaneutrons/aros-toolchains/commit/d7e79afc71f02dcc35a3e94c51d043078e629099))
* **release:** tolerate unreachable source servers ([#196](https://github.com/metaneutrons/aros-toolchains/issues/196)) ([5a6fca2](https://github.com/metaneutrons/aros-toolchains/commit/5a6fca2c4ed647cf7aeb9aa51eb3b52fe9e15b76))
* **sdk:** declare the source-owned SoftFloat fetch marker ([2a7885d](https://github.com/metaneutrons/aros-toolchains/commit/2a7885dbb5bfbbb295df8b9f88b3d9317ad52b9a))
* standardize toolchain release display titles ([7517fdb](https://github.com/metaneutrons/aros-toolchains/commit/7517fdb91bdebec9ddd003b92493dd02a93596ca))
* **toolchain:** accept release tags in candidate assembly ([#181](https://github.com/metaneutrons/aros-toolchains/issues/181)) ([89b42e3](https://github.com/metaneutrons/aros-toolchains/commit/89b42e3a3c15d2f6500ea9a5af530847372075f0))
* **toolchain:** bind aros-tools 0.6.19 and lock zstd for the GNU candidates ([#186](https://github.com/metaneutrons/aros-toolchains/issues/186)) ([6de97e0](https://github.com/metaneutrons/aros-toolchains/commit/6de97e0b5bdca68bd8a9705b8fa0578303294460))
* **toolchain:** bind aros-tools 0.6.21 for reproducible GCC cc1 ([#187](https://github.com/metaneutrons/aros-toolchains/issues/187)) ([6d3d9b9](https://github.com/metaneutrons/aros-toolchains/commit/6d3d9b94355f05612a362df2abdcdd29d7f15ce0))
* **toolchain:** fingerprint SDKs from upstream source ([#193](https://github.com/metaneutrons/aros-toolchains/issues/193)) ([1aec9a4](https://github.com/metaneutrons/aros-toolchains/commit/1aec9a43f2b3500db73a7fce57a5c9918df5c935))
* **toolchain:** load compatibility ports only for SDK selections ([#185](https://github.com/metaneutrons/aros-toolchains/issues/185)) ([71d73c1](https://github.com/metaneutrons/aros-toolchains/commit/71d73c15605f20eeeb915bc09ab17772f9f4a786))
* **toolchain:** pin deterministic GCC checksum source ([467f593](https://github.com/metaneutrons/aros-toolchains/commit/467f593be5519852bf6a90ab6ff5ceea3b1357a3))
* **toolchain:** preserve selection bytes during transport retention ([f130a06](https://github.com/metaneutrons/aros-toolchains/commit/f130a06cdc42c3de83dd9575283efcc5aee266b0))
* **toolchain:** release the comparison receipt's publication lock before the result checks ([#159](https://github.com/metaneutrons/aros-toolchains/issues/159)) ([c98f248](https://github.com/metaneutrons/aros-toolchains/commit/c98f248788f33ddfe4afae2a243a1678037d1c4d))
* **toolchain:** retry a read-only GitHub observation on a provider error ([#140](https://github.com/metaneutrons/aros-toolchains/issues/140)) ([e179d83](https://github.com/metaneutrons/aros-toolchains/commit/e179d830b197438152bc6f77527798e7fe0e3bc8))
* **toolchains:** admit explicit same-attempt source owners ([5bc4d95](https://github.com/metaneutrons/aros-toolchains/commit/5bc4d95930bea62b4a78c0f834ec65fea86e577f))
* **toolchains:** align classic zlib cache with source revision ([4822afe](https://github.com/metaneutrons/aros-toolchains/commit/4822afee3f5bf9f69972bbb68f92bb76953ca092))
* **toolchains:** bind V2 provenance to external subject roots ([5257aba](https://github.com/metaneutrons/aros-toolchains/commit/5257aba691cf2147c9cd0a8263aba432b4b292ba))
* **toolchains:** bound artifact payload writes before download ([6a86559](https://github.com/metaneutrons/aros-toolchains/commit/6a8655994498d455b282802cafb1cb94a7e7e2b6))
* **toolchains:** close LLVM compiler Unicode source inputs ([54fec99](https://github.com/metaneutrons/aros-toolchains/commit/54fec99270c440539f11610f19826dadef8b28d5))
* **toolchain:** select the aros-tools 0.6.14 commit for the development runtime ([#134](https://github.com/metaneutrons/aros-toolchains/issues/134)) ([c769192](https://github.com/metaneutrons/aros-toolchains/commit/c769192795aac6143bd8c439ce23eecc6be5fc2c))
* **toolchains:** make archive selection checks explicit ([9c2f5e1](https://github.com/metaneutrons/aros-toolchains/commit/9c2f5e12fff26ce8e1d0f98977bbde9aa3a5d7e7))
* **toolchain:** use valid diagnostic SDK release IDs ([#180](https://github.com/metaneutrons/aros-toolchains/issues/180)) ([ef7249b](https://github.com/metaneutrons/aros-toolchains/commit/ef7249b8a65aeccf8275ef97cf385bce19282c71))
* **toolchain:** validate the real native transport result shape in the compiler owner collector ([#141](https://github.com/metaneutrons/aros-toolchains/issues/141)) ([29fb2c7](https://github.com/metaneutrons/aros-toolchains/commit/29fb2c71cc192b727dc7a4dcbe69044d594e32bf))

## [0.1.4](https://github.com/metaneutrons/aros-toolchains/compare/v0.1.3...v0.1.4) (2026-09-27)


### Bug Fixes

* seed lock-verified Chromium zlib for release builds ([ab086d5](https://github.com/metaneutrons/aros-toolchains/commit/ab086d509a902b1867b0f27421f88b193b061002))

## [0.1.3](https://github.com/metaneutrons/aros-toolchains/compare/v0.1.2...v0.1.3) (2026-09-26)


### Bug Fixes

* bind native executor to released tools runtime ([f96078f](https://github.com/metaneutrons/aros-toolchains/commit/f96078f385f3657deda261eb3560793aed50d44d))

## [0.1.2](https://github.com/metaneutrons/aros-toolchains/compare/v0.1.1...v0.1.2) (2026-09-26)


### Bug Fixes

* pin qualified AROS-NX source commit ([#8](https://github.com/metaneutrons/aros-toolchains/issues/8)) ([e43c2d1](https://github.com/metaneutrons/aros-toolchains/commit/e43c2d111600c405dc1d7f37bcf5eb3d8e59faf2))
* retain compatibility failure logs and scope replay lanes ([cae0a59](https://github.com/metaneutrons/aros-toolchains/commit/cae0a595230fb3548bc68f0a2b6d6725b6bc1c91))
* seal CMake compatibility sources offline ([859aa93](https://github.com/metaneutrons/aros-toolchains/commit/859aa933a1e5f43a53411fea78faae8b8b279ba3))

## [0.1.1](https://github.com/metaneutrons/aros-toolchains/compare/v0.1.0...v0.1.1) (2026-09-26)


### Bug Fixes

* bound compatibility source fetch retries ([#5](https://github.com/metaneutrons/aros-toolchains/issues/5)) ([5b6e6b4](https://github.com/metaneutrons/aros-toolchains/commit/5b6e6b4339bdfb38b69a0784f1d16bd2ce4221a1))

## 0.1.0 (2026-09-26)


### Features

* establish native toolchain release producer ([7af70fc](https://github.com/metaneutrons/aros-toolchains/commit/7af70fcb392846d380d49898da3bc19350f6a7a8))


### Bug Fixes

* let Release Please create initial changelog heading ([#4](https://github.com/metaneutrons/aros-toolchains/issues/4)) ([5935d56](https://github.com/metaneutrons/aros-toolchains/commit/5935d565f193ac013f4faa166f4865f13cbfa81f))
* remove duplicate changelog bootstrap section ([#3](https://github.com/metaneutrons/aros-toolchains/issues/3)) ([63536df](https://github.com/metaneutrons/aros-toolchains/commit/63536dfc820d5a2edc671b206ad41f1c1857279e))
* start Release Please at version 0.1.0 ([#2](https://github.com/metaneutrons/aros-toolchains/issues/2)) ([00632a9](https://github.com/metaneutrons/aros-toolchains/commit/00632a9dfdda99eceb582ba99739a3b31882255e))

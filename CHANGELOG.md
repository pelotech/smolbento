# Changelog

## [0.54.1](https://github.com/pelotech/smolbento/compare/v0.54.0...v0.54.1) (2026-12-30)


### Bug Fixes

* **deps:** pin smolvm 1.46.1 ([#450](https://github.com/pelotech/smolbento/issues/450)) ([2184c90](https://github.com/pelotech/smolbento/commit/2184c90a7357f598d0daf4abcf0538fd31ba2f95))
* **deps:** pin smolvm 1.46.5 ([#452](https://github.com/pelotech/smolbento/issues/452)) ([4de0101](https://github.com/pelotech/smolbento/commit/4de010110d7825437255a7eaf3d416e71bea1e78))
* **egress:** refuse TLS to a secret's host under another name ([#453](https://github.com/pelotech/smolbento/issues/453)) ([db90127](https://github.com/pelotech/smolbento/commit/db90127291376997e2d46e0303c8fc1513344de0))

## [0.54.0](https://github.com/pelotech/smolbento/compare/v0.53.0...v0.54.0) (2026-12-29)


### Features

* **display:** give a sandbox a display when a kit asks (display@1) ([#444](https://github.com/pelotech/smolbento/issues/444)) ([bdaec88](https://github.com/pelotech/smolbento/commit/bdaec889f40f511e34a508df5dac8c2a3c976d47))


### Bug Fixes

* **deps:** update russh to 0.67.1 ([#448](https://github.com/pelotech/smolbento/issues/448)) ([137bcda](https://github.com/pelotech/smolbento/commit/137bcdaa60908a3e7462bd762123119df4182bac))
* **kits:** record an optional credential that was skipped as skipped ([#447](https://github.com/pelotech/smolbento/issues/447)) ([beb26dc](https://github.com/pelotech/smolbento/commit/beb26dc69957259e33c1ff4a0c1b9a2204067eb3))
* **ssh:** slow an upload to its reader's pace instead of cutting it off ([#449](https://github.com/pelotech/smolbento/issues/449)) ([4724d78](https://github.com/pelotech/smolbento/commit/4724d788fb0e156f53e084602fc6a0f463e4477d))


### Chores

* **deps:** lock file maintenance ([#446](https://github.com/pelotech/smolbento/issues/446)) ([e46e6ec](https://github.com/pelotech/smolbento/commit/e46e6ecd6c6e27aa1f5f40aba934bbb96aa7f36d))

## [0.53.0](https://github.com/pelotech/smolbento/compare/v0.52.0...v0.53.0) (2026-12-27)


### Features

* **clipboard:** give a sandbox the host clipboard, and ship the clipboard kit ([#443](https://github.com/pelotech/smolbento/issues/443)) ([bb76477](https://github.com/pelotech/smolbento/commit/bb76477be89beba12a578f2e6ecd45969d36f919))
* **clipboard:** grant the clipboard per kit, and let a sandbox read it ([#442](https://github.com/pelotech/smolbento/issues/442)) ([f6dff47](https://github.com/pelotech/smolbento/commit/f6dff47bb2b11dc5dfc9a832f65d36227bfa98a4))
* **kits:** give a sandbox a GPU when a kit asks (gpu@1) ([#440](https://github.com/pelotech/smolbento/issues/440)) ([0dd1c2e](https://github.com/pelotech/smolbento/commit/0dd1c2edfe7e464a0fd60f9e7434a4a4fe2e079f))

## [0.52.0](https://github.com/pelotech/smolbento/compare/v0.51.0...v0.52.0) (2026-12-27)


### Features

* **docker:** keep Docker's data across recreate (dockerd@1) ([#437](https://github.com/pelotech/smolbento/issues/437)) ([140942b](https://github.com/pelotech/smolbento/commit/140942bf9a458a5a31c553ea159052557ade992d))
* **kits:** reject a kit capability at create (--reject-capability) ([#439](https://github.com/pelotech/smolbento/issues/439)) ([46baa2e](https://github.com/pelotech/smolbento/commit/46baa2ec6a44314df280f8e7c8fcf1804c418017))


### Chores

* **conformance:** pass kit arguments to recreate, and list volume@1 as claimed ([#435](https://github.com/pelotech/smolbento/issues/435)) ([7303bd8](https://github.com/pelotech/smolbento/commit/7303bd8626be491227ed7d0aa4e93c686ae4f559))
* **deps:** update rust crate ssh-key to v0.7.1 ([#438](https://github.com/pelotech/smolbento/issues/438)) ([e080505](https://github.com/pelotech/smolbento/commit/e080505fa38a9166c731cf71721073c6fb65f9f4))

## [0.51.0](https://github.com/pelotech/smolbento/compare/v0.50.0...v0.51.0) (2026-12-26)


### Features

* add `bento recreate` ([#429](https://github.com/pelotech/smolbento/issues/429)) ([bcfb9ae](https://github.com/pelotech/smolbento/commit/bcfb9ae8e1038f0647123d13242d0bcda9559065))
* **kits:** keep volumes for the next sandbox of the same name (volume@1) ([#433](https://github.com/pelotech/smolbento/issues/433)) ([a03bcb1](https://github.com/pelotech/smolbento/commit/a03bcb1b97e93a6285cee39fbb9b79f62ce91304))
* **kits:** record which capabilities a sandbox got or skipped ([#427](https://github.com/pelotech/smolbento/issues/427)) ([ef63bb1](https://github.com/pelotech/smolbento/commit/ef63bb1dda3f101a707cad6f8fd9b65e3ca7a1f7))


### Bug Fixes

* keep kit order and local kit paths across `bento recreate` ([#430](https://github.com/pelotech/smolbento/issues/430)) ([e03e9c2](https://github.com/pelotech/smolbento/commit/e03e9c2183c11417d072bd7e4807f4ac8a6113fe))
* **kits:** keep one cached copy of a built kit image ([#432](https://github.com/pelotech/smolbento/issues/432)) ([a03bd4e](https://github.com/pelotech/smolbento/commit/a03bd4ed059475aa89a89e4c45f0aeb02f185de1))


### Refactors

* **kits:** skip copying out a kit image that is already cached ([#434](https://github.com/pelotech/smolbento/issues/434)) ([85f5f56](https://github.com/pelotech/smolbento/commit/85f5f56cd76d20586cb135e9ef01862021dc1908))
* share the agent sign-in, and test the login kit and URL checks ([#431](https://github.com/pelotech/smolbento/issues/431)) ([d71ddec](https://github.com/pelotech/smolbento/commit/d71ddec5465bed4ef782a94a65c9b84a94359042))

## [0.50.0](https://github.com/pelotech/smolbento/compare/v0.49.1...v0.50.0) (2026-12-26)


### Features

* **kits:** accept acp@1, and document using an agent from an editor ([#426](https://github.com/pelotech/smolbento/issues/426)) ([f2fdc8f](https://github.com/pelotech/smolbento/commit/f2fdc8f0001c1300e59362e9370e58c0d3fdb347))
* **kits:** open URLs only for kits that ask (open-url@1) ([#424](https://github.com/pelotech/smolbento/issues/424)) ([2c80258](https://github.com/pelotech/smolbento/commit/2c8025854338833427e3de2d24d10dd53aee76d3))

## [0.49.1](https://github.com/pelotech/smolbento/compare/v0.49.0...v0.49.1) (2026-12-26)


### Bug Fixes

* **deps:** pin smolvm 1.45.13 ([#422](https://github.com/pelotech/smolbento/issues/422)) ([3d73642](https://github.com/pelotech/smolbento/commit/3d73642a37541ef3970ce13b755a042ed9888c18))

## [0.49.0](https://github.com/pelotech/smolbento/compare/v0.48.0...v0.49.0) (2026-12-25)


### Features

* **secrets:** read ref and command secrets again while a sandbox runs ([#417](https://github.com/pelotech/smolbento/issues/417)) ([5854c76](https://github.com/pelotech/smolbento/commit/5854c76de0852365b078f747435ccc6c40d3ab2b))
* **secrets:** use a ChatGPT subscription with `secret set openai --oauth` ([#420](https://github.com/pelotech/smolbento/issues/420)) ([55f6dad](https://github.com/pelotech/smolbento/commit/55f6dadc7408f56ac1e5148b3efa23f6b9b918b4))
* **secrets:** use a Google subscription with `secret set antigravity --oauth` ([#421](https://github.com/pelotech/smolbento/issues/421)) ([a4ab7ac](https://github.com/pelotech/smolbento/commit/a4ab7ac05b4762a9ed485b53e69ed6232be3f97f))


### Bug Fixes

* **deps:** update rust crate oci-client to 0.20.0 ([#418](https://github.com/pelotech/smolbento/issues/418)) ([4c409cb](https://github.com/pelotech/smolbento/commit/4c409cb6af433dedc441ef73693734a70bb89c84))
* **kits:** start agents whose kit says how to send a key you have set ([#416](https://github.com/pelotech/smolbento/issues/416)) ([da18b7f](https://github.com/pelotech/smolbento/commit/da18b7f0a55e84999b0250182e2020b6a1b59cdc))


### Chores

* **deps:** update actions/create-github-app-token action to v3.5.0 ([#415](https://github.com/pelotech/smolbento/issues/415)) ([5dc3dbc](https://github.com/pelotech/smolbento/commit/5dc3dbc3f84c348a1513ffab05d7b5680b8d63c7))
* **deps:** update googleapis/release-please-action action to v5.0.4 ([#414](https://github.com/pelotech/smolbento/issues/414)) ([8863b10](https://github.com/pelotech/smolbento/commit/8863b10fc69ff2ccd692da901c97ff2427b3386a))


### Tests

* start fresh when macOS cleaned the VM test home ([#412](https://github.com/pelotech/smolbento/issues/412)) ([abe8e5f](https://github.com/pelotech/smolbento/commit/abe8e5fbbb731b8453a0d22da3fe77cf2be91ae3))

## [0.48.0](https://github.com/pelotech/smolbento/compare/v0.47.10...v0.48.0) (2026-12-25)


### Features

* add mount and umount ([#411](https://github.com/pelotech/smolbento/issues/411)) ([62e77ac](https://github.com/pelotech/smolbento/commit/62e77ac5bb4e8208baaca178eaf3ccb200e51689))
* **kits:** follow the kit spec at a09a310 ([#408](https://github.com/pelotech/smolbento/issues/408)) ([c312d04](https://github.com/pelotech/smolbento/commit/c312d048b5623f27ee1cad34939efb3e6745592d))
* **kits:** judge install steps by the install network rules alone ([#410](https://github.com/pelotech/smolbento/issues/410)) ([768beda](https://github.com/pelotech/smolbento/commit/768beda88f61781187cbe82d90bea4eb5d526fbe))

## [0.47.10](https://github.com/pelotech/smolbento/compare/v0.47.9...v0.47.10) (2026-12-25)


### Bug Fixes

* refuse mounts that expose host files, and rm of a running sandbox ([#406](https://github.com/pelotech/smolbento/issues/406)) ([ac0d5fb](https://github.com/pelotech/smolbento/commit/ac0d5fb0cd6c85950b7fbf6cc5b0df8164630cca))
* send custom secrets only in the usual auth headers by default ([#407](https://github.com/pelotech/smolbento/issues/407)) ([cad3f44](https://github.com/pelotech/smolbento/commit/cad3f446920291b8875b990afc31c946c34c32c4))


### Refactors

* use library code for hex, URL decoding and networks ([#404](https://github.com/pelotech/smolbento/issues/404)) ([c8f165d](https://github.com/pelotech/smolbento/commit/c8f165d57694d837ea587e0e12629350853bb333))

## [0.47.9](https://github.com/pelotech/smolbento/compare/v0.47.8...v0.47.9) (2026-12-25)


### Bug Fixes

* create sandboxes while a secret's host is unreachable ([#403](https://github.com/pelotech/smolbento/issues/403)) ([2b9853f](https://github.com/pelotech/smolbento/commit/2b9853ff4fe5a752f614e15000c853da40f0e967))
* deny everything when policy.toml is lost, and four smaller audit findings ([#398](https://github.com/pelotech/smolbento/issues/398)) ([634f987](https://github.com/pelotech/smolbento/commit/634f9871bbe1311000094612c101159bfdfb7593))
* keep commits on no branch from run --rm, and two smaller audit findings ([#400](https://github.com/pelotech/smolbento/issues/400)) ([d25b69e](https://github.com/pelotech/smolbento/commit/d25b69e0880b6fee07eaa16c8f9bb390c1fb5153))
* say how to rescue a sandbox whose disk is full ([#401](https://github.com/pelotech/smolbento/issues/401)) ([6cfdf08](https://github.com/pelotech/smolbento/commit/6cfdf087c729a3456371bfc722a752e8f3d12c8a))
* show what hosted egress refused in policy log ([#402](https://github.com/pelotech/smolbento/issues/402)) ([8492dfe](https://github.com/pelotech/smolbento/commit/8492dfe92652e1c7bef744c1e144791d3dc1afe5))

## [0.47.8](https://github.com/pelotech/smolbento/compare/v0.47.7...v0.47.8) (2026-12-25)


### Bug Fixes

* don't prune a sandbox that was started meanwhile, and five smaller audit findings ([#395](https://github.com/pelotech/smolbento/issues/395)) ([f5b6566](https://github.com/pelotech/smolbento/commit/f5b6566c05dd7fa922e92df6badc8c55779aefa9))
* drop a false policy warning under allow-all, and say why sftp and scp fail ([#391](https://github.com/pelotech/smolbento/issues/391)) ([54631cf](https://github.com/pelotech/smolbento/commit/54631cf53a9c8658fa7180f3bd0be8945058d35a))
* keep a run --rm sandbox whose commits weren't fetched, and four smaller audit findings ([#392](https://github.com/pelotech/smolbento/issues/392)) ([6273362](https://github.com/pelotech/smolbento/commit/6273362a26d59df9d1fa620035951a963be1eca4))
* keep edited skills on update, trim the kit cache, and three smaller audit findings ([#390](https://github.com/pelotech/smolbento/issues/390)) ([a518719](https://github.com/pelotech/smolbento/commit/a5187192a6ae5f82aa9008c0f7736af563dc51da))
* keep environment files read-only for the agent, and four smaller audit findings ([#388](https://github.com/pelotech/smolbento/issues/388)) ([4700899](https://github.com/pelotech/smolbento/commit/47008990fe3f640b32c411ef4f0c0b3c7dc06f90))
* keep the network up while secrets are read, and four smaller audit findings ([#397](https://github.com/pelotech/smolbento/issues/397)) ([371e370](https://github.com/pelotech/smolbento/commit/371e370f5b5260daecdcb090f45f65b7bdae7fcd))
* refuse a host port that's in use, and four smaller audit findings ([#396](https://github.com/pelotech/smolbento/issues/396)) ([14475e2](https://github.com/pelotech/smolbento/commit/14475e29693657992a76fa8b2f8878664b7bb5f3))
* update smolvm to 1.45.5, in hosted egress too ([#393](https://github.com/pelotech/smolbento/issues/393)) ([727e2c1](https://github.com/pelotech/smolbento/commit/727e2c1debf149c508742716c33d9a71ece03be9))


### Chores

* **deps:** update dependency sigstore/cosign to v3.1.7 ([#394](https://github.com/pelotech/smolbento/issues/394)) ([e23a5a5](https://github.com/pelotech/smolbento/commit/e23a5a51944403ea07297d4ac316a28a5e3563b1))

## [0.47.7](https://github.com/pelotech/smolbento/compare/v0.47.6...v0.47.7) (2026-12-24)


### Bug Fixes

* create without a folder, DNS under deny-all, and two smaller audit findings ([#382](https://github.com/pelotech/smolbento/issues/382)) ([d8d44eb](https://github.com/pelotech/smolbento/commit/d8d44eb50adf1c9cf8148f6ec81fb7b736bbf90b))
* docker logins that block or hang kit pulls, and silent skips in skills import ([#384](https://github.com/pelotech/smolbento/issues/384)) ([479727e](https://github.com/pelotech/smolbento/commit/479727ea6c529a92fa8b8e7839c7b3bcd0d1610c))
* keep a sandbox while exec or SSH uses it, and three smaller audit findings ([#380](https://github.com/pelotech/smolbento/issues/380)) ([bdf1b4e](https://github.com/pelotech/smolbento/commit/bdf1b4e96275c16d53211950400c59745779f38f))
* refuse clashing sandbox names, and keep env file numbers and secrets intact ([#383](https://github.com/pelotech/smolbento/issues/383)) ([993e8c5](https://github.com/pelotech/smolbento/commit/993e8c5d5e147c62862d276a930965d063a19175))
* refuse half-created sandboxes and unusable folder names, and cp files into folders ([#386](https://github.com/pelotech/smolbento/issues/386)) ([21a916d](https://github.com/pelotech/smolbento/commit/21a916d3a257812c60d8d22156b3ce792db75c35))
* report misspelled settings and policy names, and four smaller audit findings ([#385](https://github.com/pelotech/smolbento/issues/385)) ([f40f6e6](https://github.com/pelotech/smolbento/commit/f40f6e6b49efd3634686b6b7bdecbb51b0cb37d8))
* template save, fork on large hosts, and three smaller audit findings ([#387](https://github.com/pelotech/smolbento/issues/387)) ([c8d1a9e](https://github.com/pelotech/smolbento/commit/c8d1a9e3003d9036b6e9e9fa5c7945c17358f0bb))

## [0.47.6](https://github.com/pelotech/smolbento/compare/v0.47.5...v0.47.6) (2026-12-24)


### Bug Fixes

* **kits:** pull kits from registry.gitlab.com again ([#376](https://github.com/pelotech/smolbento/issues/376)) ([fb04f92](https://github.com/pelotech/smolbento/commit/fb04f927d267872d40562a2f8d556fdd82cec081))
* large SSH uploads, unbounded egress.log and four smaller audit findings ([#378](https://github.com/pelotech/smolbento/issues/378)) ([15a6f52](https://github.com/pelotech/smolbento/commit/15a6f526036fdddc6bf5f54470a690531166d2fa))


### Tests

* **e2e:** stop probing api.github.com in the wildcard deny test ([#377](https://github.com/pelotech/smolbento/issues/377)) ([eb46d42](https://github.com/pelotech/smolbento/commit/eb46d426fe4a085a4a7944a9407701c1ad666ad8))

## [0.47.5](https://github.com/pelotech/smolbento/compare/v0.47.4...v0.47.5) (2026-12-23)


### Bug Fixes

* **deps:** pin smolvm 1.43.0 ([#364](https://github.com/pelotech/smolbento/issues/364)) ([f590a94](https://github.com/pelotech/smolbento/commit/f590a9436d362d1e10b7d9623f166968499a9c72))
* **deps:** pin smolvm 1.45.0 ([#373](https://github.com/pelotech/smolbento/issues/373)) ([be1908f](https://github.com/pelotech/smolbento/commit/be1908f05efdefd54ebbeb9041686aa4c5d3c47d))
* **deps:** update rust crate oci-client to 0.19.0 ([#374](https://github.com/pelotech/smolbento/issues/374)) ([4435169](https://github.com/pelotech/smolbento/commit/4435169f59a21313be4bfc1cea7439d293ccaf5b))
* **deps:** update rust crate ssh-key to v0.7.0 ([#358](https://github.com/pelotech/smolbento/issues/358)) ([3f4b4ee](https://github.com/pelotech/smolbento/commit/3f4b4ee62fd31c53a8d79da9c79ba29a8aa9f951))
* say smolbento, not smolvm, keeps published ports on loopback ([#366](https://github.com/pelotech/smolbento/issues/366)) ([554ae29](https://github.com/pelotech/smolbento/commit/554ae29f7f3c2a1baf0a964f6d2ee621c9ee52c9))


### Chores

* **deps:** lock file maintenance ([#368](https://github.com/pelotech/smolbento/issues/368)) ([0b90fcf](https://github.com/pelotech/smolbento/commit/0b90fcfa2768c50eebb57e2c0b4ed7a33bc51259))
* **deps:** update cachix/install-nix-action action to v32.1.1 ([#369](https://github.com/pelotech/smolbento/issues/369)) ([9fd8df4](https://github.com/pelotech/smolbento/commit/9fd8df4ab6f29af2f55f90ece155a876c39bc3e7))
* **deps:** update googleapis/release-please-action action to v5.0.3 ([#370](https://github.com/pelotech/smolbento/issues/370)) ([0a2e440](https://github.com/pelotech/smolbento/commit/0a2e440400af65b849143da90e679185218a74a3))
* **deps:** update rust crate rustls to v0.23.49 ([#363](https://github.com/pelotech/smolbento/issues/363)) ([6f5ac9f](https://github.com/pelotech/smolbento/commit/6f5ac9f14f5e2f501a038b6a9472b56bdee1059a))
* **deps:** update rust crate serde-saphyr to v3.1.0 ([#367](https://github.com/pelotech/smolbento/issues/367)) ([4900b7a](https://github.com/pelotech/smolbento/commit/4900b7aa4ab6cdeffadcb828e8cb82fba1ec8fd3))
* **deps:** update rust crate tar to v0.4.47 ([#371](https://github.com/pelotech/smolbento/issues/371)) ([9ccbf35](https://github.com/pelotech/smolbento/commit/9ccbf3544efcd1b3497eb8e4d15200eee3b1ec8f))
* **deps:** update tokio-tracing monorepo ([#372](https://github.com/pelotech/smolbento/issues/372)) ([07a1395](https://github.com/pelotech/smolbento/commit/07a1395c37a8df9bc96f434d542b59f3a3b2823a))


### Tests

* **e2e:** print wget's output when a probe gets no HTTP answer ([#375](https://github.com/pelotech/smolbento/issues/375)) ([af8947f](https://github.com/pelotech/smolbento/commit/af8947fb987319a53bc2c39fc37609ef5156e9bb))

## [0.47.4](https://github.com/pelotech/smolbento/compare/v0.47.3...v0.47.4) (2026-12-17)


### Bug Fixes

* **deps:** pin smolvm 1.41.4, fixing workspace file modes on macOS ([#361](https://github.com/pelotech/smolbento/issues/361)) ([ea046aa](https://github.com/pelotech/smolbento/commit/ea046aa1f2736736e35a6f1cd5be5e6a05406be4))


### Chores

* **deps:** update googleapis/release-please-action action to v5.0.2 ([#360](https://github.com/pelotech/smolbento/issues/360)) ([36bdcb3](https://github.com/pelotech/smolbento/commit/36bdcb38f5671f6920f6adf0d3ce3ae0ba87435f))

## [0.47.3](https://github.com/pelotech/smolbento/compare/v0.47.2...v0.47.3) (2026-12-15)


### Bug Fixes

* **deps:** update russh to 0.66.1 from crates.io and group it with ssh-key in Renovate ([#357](https://github.com/pelotech/smolbento/issues/357)) ([05cb2ac](https://github.com/pelotech/smolbento/commit/05cb2ac6171cddd1f319b8e4b14f69365a6dd6d4))
* unbreak pre-commit on main (rustls ring deprecation) and update serde-saphyr to 3.0.0 ([#356](https://github.com/pelotech/smolbento/issues/356)) ([b699fbe](https://github.com/pelotech/smolbento/commit/b699fbeb0133af5fbc95a1284087c4e55adfbd08))


### Chores

* **deps:** lock file maintenance ([#354](https://github.com/pelotech/smolbento/issues/354)) ([171dfa8](https://github.com/pelotech/smolbento/commit/171dfa88bb832b420dc699db6971d8ef88292d4c))
* **deps:** pin smolvm 1.40.12 ([#351](https://github.com/pelotech/smolbento/issues/351)) ([2e04b50](https://github.com/pelotech/smolbento/commit/2e04b509134fe1b91e0289bb1acd4e680ca8b17a))
* **deps:** pin smolvm 1.41.1 ([#359](https://github.com/pelotech/smolbento/issues/359)) ([576490d](https://github.com/pelotech/smolbento/commit/576490dc6636acbe2373b4bce3e59885067fab1b))
* **deps:** update rust crate rcgen to v0.14.12 ([#355](https://github.com/pelotech/smolbento/issues/355)) ([c50e183](https://github.com/pelotech/smolbento/commit/c50e183381fc6220a09ba28a4b4b5d8d6dd6bedc))
* **deps:** update rust crate rustls to v0.23.48 ([#350](https://github.com/pelotech/smolbento/issues/350)) ([59de5c6](https://github.com/pelotech/smolbento/commit/59de5c68a119491c36d37ba1b896f1b2669db202))

## [0.47.2](https://github.com/pelotech/smolbento/compare/v0.47.1...v0.47.2) (2026-12-09)


### Bug Fixes

* **egress:** take smolvm-credentials from 1.40.8, forwarding masked placeholder text ([#347](https://github.com/pelotech/smolbento/issues/347)) ([faec744](https://github.com/pelotech/smolbento/commit/faec74464331d0c41ec291b2fe2b5ca68b58c963))


### Chores

* **deps:** pin smolvm 1.40.8 ([#346](https://github.com/pelotech/smolbento/issues/346)) ([77bde64](https://github.com/pelotech/smolbento/commit/77bde64e8a5d8d46fa007d3845919763cd39d4fe))
* **deps:** update rust crate http to v1.6.0 ([#345](https://github.com/pelotech/smolbento/issues/345)) ([cbaa963](https://github.com/pelotech/smolbento/commit/cbaa963f5a753dea1a4c31a5286e35dfb46a68a3))

## [0.47.1](https://github.com/pelotech/smolbento/compare/v0.47.0...v0.47.1) (2026-12-07)


### Bug Fixes

* **egress:** take smolvm-credentials from 1.40.2, forwarding placeholder text in non-form bodies ([#341](https://github.com/pelotech/smolbento/issues/341)) ([c73d263](https://github.com/pelotech/smolbento/commit/c73d263a8f60ef8f4c90767bcd9586031df4c12d))


### Chores

* **deps:** lock file maintenance ([#342](https://github.com/pelotech/smolbento/issues/342)) ([bcc1e24](https://github.com/pelotech/smolbento/commit/bcc1e24bd57785bacbcd70fdbe263b46eb62534a))
* **deps:** lock file maintenance ([#344](https://github.com/pelotech/smolbento/issues/344)) ([7eebc74](https://github.com/pelotech/smolbento/commit/7eebc74ce4416230870de82d3a9d01d8e3158927))
* **deps:** pin smolvm 1.40.2 ([#340](https://github.com/pelotech/smolbento/issues/340)) ([547cd8b](https://github.com/pelotech/smolbento/commit/547cd8b2e31adbf1610f5bc4debe3be83c9d0774))

## [0.47.0](https://github.com/pelotech/smolbento/compare/v0.46.0...v0.47.0) (2026-12-03)


### Features

* **env:** sandboxOptions.gpu and pullPolicy: always, plus a hidden create --gpu ([#337](https://github.com/pelotech/smolbento/issues/337)) ([1ff95b7](https://github.com/pelotech/smolbento/commit/1ff95b73cb71cd68a7a59d14a6caa3cc8e80110d))


### Chores

* **deps:** update dependency sigstore/cosign to v3.1.6 ([#338](https://github.com/pelotech/smolbento/issues/338)) ([b0fc293](https://github.com/pelotech/smolbento/commit/b0fc293fa5c3f7009f53b82b7f110c5a8df198b9))

## [0.46.0](https://github.com/pelotech/smolbento/compare/v0.45.1...v0.46.0) (2026-12-02)


### Features

* policy check http, template prune, df and secret set-custom --header ([#336](https://github.com/pelotech/smolbento/issues/336)) ([10b2a24](https://github.com/pelotech/smolbento/commit/10b2a249ad948b225bcb74720df5751530eba8d0))
* sbx 0.55 catch-up: port group, setup ssh --alias, secret ls filters and small flags ([#335](https://github.com/pelotech/smolbento/issues/335)) ([47a3b8b](https://github.com/pelotech/smolbento/commit/47a3b8bf2f8dd0d43b8de8200dc393432ce5d686))
* **secret:** secret import, plus sbx's --all-sandboxes and cloud-only template flags ([#333](https://github.com/pelotech/smolbento/issues/333)) ([0d82d23](https://github.com/pelotech/smolbento/commit/0d82d23ffa1f51281a68611046603cbff34bbf57))

## [0.45.1](https://github.com/pelotech/smolbento/compare/v0.45.0...v0.45.1) (2026-12-01)


### Chores

* **deps:** pin smolvm 1.38.2 ([#331](https://github.com/pelotech/smolbento/issues/331)) ([1460af2](https://github.com/pelotech/smolbento/commit/1460af254a1ff2640dcb7d8f0c0b64ed3deca5ba))

## [0.45.0](https://github.com/pelotech/smolbento/compare/v0.44.1...v0.45.0) (2026-12-01)


### Features

* close small sbx 0.55 gaps in inspect, template ls, secret and --pull never ([#326](https://github.com/pelotech/smolbento/issues/326)) ([50b3eb1](https://github.com/pelotech/smolbento/commit/50b3eb10ddc08321c112bf4a0dd305cc5ad460c2))
* registry logins inside sandboxes with --all-sandboxes and --sandbox ([#328](https://github.com/pelotech/smolbento/issues/328)) ([3547451](https://github.com/pelotech/smolbento/commit/35474517f180e21593f675329319cbbf8e9b3395))


### Chores

* **deps:** update dependency sigstore/cosign to v3.1.5 ([#329](https://github.com/pelotech/smolbento/issues/329)) ([0e598b4](https://github.com/pelotech/smolbento/commit/0e598b4cacf4e28f3f26e097631b9b71e09a36d6))
* **deps:** update sigstore/cosign-installer action to v4.1.4 ([#330](https://github.com/pelotech/smolbento/issues/330)) ([f491343](https://github.com/pelotech/smolbento/commit/f4913439fc89ef283c4c1edeba7952a86b233145))

## [0.44.1](https://github.com/pelotech/smolbento/compare/v0.44.0...v0.44.1) (2026-12-01)


### Chores

* **deps:** pin smolvm 1.38.0 ([#324](https://github.com/pelotech/smolbento/issues/324)) ([a705523](https://github.com/pelotech/smolbento/commit/a705523f66e43ecaeba0596d5c53e7c6e3e5cbe6))

## [0.44.0](https://github.com/pelotech/smolbento/compare/v0.43.0...v0.44.0) (2026-11-30)


### Features

* sandbox --clone clones every repo you list ([#322](https://github.com/pelotech/smolbento/issues/322)) ([43d5ed8](https://github.com/pelotech/smolbento/commit/43d5ed8b579d7a542fbcc6e8e9a213766b78e537))

## [0.43.0](https://github.com/pelotech/smolbento/compare/v0.42.1...v0.43.0) (2026-11-30)


### Features

* ls and inspect list every workspace and mount, as sbx 0.55 ([#320](https://github.com/pelotech/smolbento/issues/320)) ([00266a9](https://github.com/pelotech/smolbento/commit/00266a90e039541845ede8f038d68bac8ad80ad4))
* mount extra workspaces at PATH:TARGET ([#319](https://github.com/pelotech/smolbento/issues/319)) ([30fda92](https://github.com/pelotech/smolbento/commit/30fda92defeac808ee27896c1b14d5eeecf24297))


### Bug Fixes

* claude login note, normalised workspace targets ([#321](https://github.com/pelotech/smolbento/issues/321)) ([1170266](https://github.com/pelotech/smolbento/commit/1170266b289e28f743d1abf771f82d3bfef88a27))


### Chores

* **deps:** lock file maintenance ([#316](https://github.com/pelotech/smolbento/issues/316)) ([bfc0f70](https://github.com/pelotech/smolbento/commit/bfc0f706efbfbb11a11a514d9d333c3207d04552))
* **deps:** update cachix/install-nix-action action to v32.1.0 ([#318](https://github.com/pelotech/smolbento/issues/318)) ([1379762](https://github.com/pelotech/smolbento/commit/1379762813b4a1dc8505e6e4cb9f68fd7a60efb8))
* **deps:** update pre-commit hook zizmorcore/zizmor-pre-commit to v1.33.1 ([#315](https://github.com/pelotech/smolbento/issues/315)) ([23bf0cc](https://github.com/pelotech/smolbento/commit/23bf0ccb4f2135e510b46703c3a5c19f3007adfe))


### Docs

* point agents at the smol-machines/smolvm checkout for smolvm source ([#313](https://github.com/pelotech/smolbento/issues/313)) ([75d594c](https://github.com/pelotech/smolbento/commit/75d594c04333344740e742184f54d3c3142d4550))

## [0.42.1](https://github.com/pelotech/smolbento/compare/v0.42.0...v0.42.1) (2026-11-27)


### Refactors

* **cli:** less boilerplate, shared env flags and helpers ([#309](https://github.com/pelotech/smolbento/issues/309)) ([f66b79c](https://github.com/pelotech/smolbento/commit/f66b79c77e36921984322749cb4ba15c3358989e))
* **kits:** one kit-fetch path, shared credential conversion, fewer duplicates ([#308](https://github.com/pelotech/smolbento/issues/308)) ([965756e](https://github.com/pelotech/smolbento/commit/965756e91c9ca1174f98f1a2b3e2b527f71783ac))
* one copy of each security check and shared helpers ([#310](https://github.com/pelotech/smolbento/issues/310)) ([ada74ae](https://github.com/pelotech/smolbento/commit/ada74aed9c59c648156cd2564707ac2f71f75002))
* simpler start path, fewer labels and smolvm call wrappers ([#307](https://github.com/pelotech/smolbento/issues/307)) ([7ae7c0c](https://github.com/pelotech/smolbento/commit/7ae7c0c8610f6c4c2d989edd9a5c94f0e041b6dc))


### Chores

* **deps:** update cachix/install-nix-action action to v32 ([#312](https://github.com/pelotech/smolbento/issues/312)) ([dffd134](https://github.com/pelotech/smolbento/commit/dffd134ddc12b5cd65ea458cb2daf843480ef3d4))

## [0.42.0](https://github.com/pelotech/smolbento/compare/v0.41.4...v0.42.0) (2026-11-27)


### Features

* **kits:** follow the kit spec at 7c8b7cd, checking clipboard@1 configs ([#297](https://github.com/pelotech/smolbento/issues/297)) ([d8ac0a6](https://github.com/pelotech/smolbento/commit/d8ac0a6aad3478ecfc9cbe30e33de04eb7cf47ef))


### Bug Fixes

* **kits:** a required credential with no secret fails the create ([#295](https://github.com/pelotech/smolbento/issues/295)) ([0ed4912](https://github.com/pelotech/smolbento/commit/0ed4912e4a43f8172e9363e7b0a1f1ca90026fc0))
* **kits:** a whole kit.env reference stays text ([#298](https://github.com/pelotech/smolbento/issues/298)) ([ac6a20f](https://github.com/pelotech/smolbento/commit/ac6a20f85c53f77810dfa96a87b81c7ded602600))
* **kits:** agent context follows the kit spec's budget, profiles and guidance ([#299](https://github.com/pelotech/smolbento/issues/299)) ([fa200b1](https://github.com/pelotech/smolbento/commit/fa200b1f2169d422264d2d99cb4517352f343718))
* **kits:** resources@1 takes the largest value any kit states ([#293](https://github.com/pelotech/smolbento/issues/293)) ([7dc734e](https://github.com/pelotech/smolbento/commit/7dc734efab1acc1ae8a3fbca005a00648939fc64))


### Chores

* **main:** release nix-kit 0.3.1 ([#306](https://github.com/pelotech/smolbento/issues/306)) ([8717412](https://github.com/pelotech/smolbento/commit/8717412ef269eaeedaed861c8498c43262f9fecb))


### Docs

* **conformance:** what selection records need ([#300](https://github.com/pelotech/smolbento/issues/300)) ([714cccc](https://github.com/pelotech/smolbento/commit/714cccc1fcb3cbc628d1f1ff29116858f6fa89ac))
* one job per page: fold comparison and development status in ([#301](https://github.com/pelotech/smolbento/issues/301)) ([8458cb3](https://github.com/pelotech/smolbento/commit/8458cb3b0a96b017bf968592b61b4ab24d155a03))
* smolvm egress doesn't follow the kit spec's network rules ([#294](https://github.com/pelotech/smolbento/issues/294)) ([b9d1c02](https://github.com/pelotech/smolbento/commit/b9d1c02697cbbeafd2a109b322b11c6aa3f02d22))
* tighten the guides; fine print moves to reference ([#302](https://github.com/pelotech/smolbento/issues/302)) ([061cc91](https://github.com/pelotech/smolbento/commit/061cc9118ddcea72e46fdf3abd3264a84301e335))
* tighten the reference pages ([#303](https://github.com/pelotech/smolbento/issues/303)) ([449d03d](https://github.com/pelotech/smolbento/commit/449d03d9259464f6bb28e956b75b2e816af641e7))

## [0.41.4](https://github.com/pelotech/smolbento/compare/v0.41.3...v0.41.4) (2026-11-26)


### Bug Fixes

* **egress:** count relayed WebSockets against the session cap ([#289](https://github.com/pelotech/smolbento/issues/289)) ([2711da5](https://github.com/pelotech/smolbento/commit/2711da58d394cf34f23bdfe81230cd2c410052c4))
* **smolvm:** run smolvm 1.37.7 ([#291](https://github.com/pelotech/smolbento/issues/291)) ([56f085d](https://github.com/pelotech/smolbento/commit/56f085df81397368ce9126d9006c459847bd3f6f))


### Refactors

* **egress:** tell the interceptor only the ruled hosts to decrypt ([#292](https://github.com/pelotech/smolbento/issues/292)) ([9618f27](https://github.com/pelotech/smolbento/commit/9618f27075e517eaada82a27bfd4f0b18697e0ad))

## [0.41.3](https://github.com/pelotech/smolbento/compare/v0.41.2...v0.41.3) (2026-11-26)


### Bug Fixes

* concurrent commands no longer drop each other's changes ([#280](https://github.com/pelotech/smolbento/issues/280)) ([b02fdc6](https://github.com/pelotech/smolbento/commit/b02fdc6870416a9a942b9680584d3045b6193edf))
* **config:** concurrent settings changes no longer drop each other ([#286](https://github.com/pelotech/smolbento/issues/286)) ([49a761c](https://github.com/pelotech/smolbento/commit/49a761c0dab162b249bec9a344945ab020f85f87))
* **egress:** a ClientHello holding a blank line is read whole; correct the cap docs ([#287](https://github.com/pelotech/smolbento/issues/287)) ([5617b57](https://github.com/pelotech/smolbento/commit/5617b571753aca21f412c79fe1b698344cb5b371))
* **ports:** pick a new host port at each start for ports published without one ([#285](https://github.com/pelotech/smolbento/issues/285)) ([a34a4da](https://github.com/pelotech/smolbento/commit/a34a4dafe11a66c3d7bba3b5cefeff9336b332c6))
* request-line trickle, start warnings, clone user, prune overflow, mapped IPv6 ([#279](https://github.com/pelotech/smolbento/issues/279)) ([fbbbd0b](https://github.com/pelotech/smolbento/commit/fbbbd0bf253d8a96fb11e367534aa8dd63c9565d))


### Refactors

* **egress:** one policy read per flow, one decision type, fewer layers ([#288](https://github.com/pelotech/smolbento/issues/288)) ([da87fb8](https://github.com/pelotech/smolbento/commit/da87fb801b5ab27094ff2661133513790ca65fe1))
* fewer smolvm calls when listing, no secret read for hosted binds ([#281](https://github.com/pelotech/smolbento/issues/281)) ([171829d](https://github.com/pelotech/smolbento/commit/171829d4224de1987c994cebb2ab77666449ebe9))
* group the kit, env and policy command files; extract provision/services ([#284](https://github.com/pelotech/smolbento/issues/284)) ([174fc46](https://github.com/pelotech/smolbento/commit/174fc46d1f1d9501c0066e4a684b3dd446cc3b87))
* reuse the shared helpers for labels, quoting, times and file writes ([#282](https://github.com/pelotech/smolbento/issues/282)) ([e275115](https://github.com/pelotech/smolbento/commit/e2751158218a3c447fa4007e0659392b7bcafbbf))
* split host_service, move bridge tests out, group kits modules ([#283](https://github.com/pelotech/smolbento/issues/283)) ([ab6455a](https://github.com/pelotech/smolbento/commit/ab6455a382f5197fcc184543a5b18bba8c3f4325))


### Tests

* **e2e:** run eight at a time locally ([#277](https://github.com/pelotech/smolbento/issues/277)) ([31a9d05](https://github.com/pelotech/smolbento/commit/31a9d05bd4543245d54fecbd1a154f5bce372194))

## [0.41.2](https://github.com/pelotech/smolbento/compare/v0.41.1...v0.41.2) (2026-11-26)


### Bug Fixes

* hosted egress, kit digest, volume mode, bridge, flow cap and fork egress ([#272](https://github.com/pelotech/smolbento/issues/272)) ([5d7e917](https://github.com/pelotech/smolbento/commit/5d7e9171ecab93bc9dd85f4689707f477dde3485))


### Refactors

* **kits:** ask the registry for a cached kit's tag once a day ([#270](https://github.com/pelotech/smolbento/issues/270)) ([da277b0](https://github.com/pelotech/smolbento/commit/da277b0c449c2484bedcc04455a4747b14b57703))
* **test:** skip fsync in unit tests ([#273](https://github.com/pelotech/smolbento/issues/273)) ([86d5607](https://github.com/pelotech/smolbento/commit/86d5607dd2bcd8cd3e24514e7a287cdf988904ae))


### Tests

* **e2e:** cache image pulls, skip needless apk installs, poll faster ([#274](https://github.com/pelotech/smolbento/issues/274)) ([c25c315](https://github.com/pelotech/smolbento/commit/c25c315c1118f8adfca4a5d95f587d00b28a3d02))
* **e2e:** share the agent kit cache, use the published nix kit on CI ([#275](https://github.com/pelotech/smolbento/issues/275)) ([ebcd9d1](https://github.com/pelotech/smolbento/commit/ebcd9d1683b8b6aee90dffb1bf090baec7fb96c1))

## [0.41.1](https://github.com/pelotech/smolbento/compare/v0.41.0...v0.41.1) (2026-11-25)


### Bug Fixes

* **config:** take a relative SMOLBENTO_*_DIR from the current directory ([#266](https://github.com/pelotech/smolbento/issues/266)) ([6bc5d15](https://github.com/pelotech/smolbento/commit/6bc5d1595bd40d84a28cba8ef0da48d5d61e5199))


### Chores

* **smolvm:** run smolvm 1.37.6 ([#268](https://github.com/pelotech/smolbento/issues/268)) ([db9b583](https://github.com/pelotech/smolbento/commit/db9b583246204b5154864bd8ba1997ef2dc9224d))


### Docs

* catch up with recent changes and say each fact once ([#269](https://github.com/pelotech/smolbento/issues/269)) ([c1c31f4](https://github.com/pelotech/smolbento/commit/c1c31f42e854ec563693d3ead6e52d25deb03881))

## [0.41.0](https://github.com/pelotech/smolbento/compare/v0.40.0...v0.41.0) (2026-11-25)


### Features

* **kits:** progressive agent-context@2 delivery for mixin text ([#260](https://github.com/pelotech/smolbento/issues/260)) ([fd3e6d5](https://github.com/pelotech/smolbento/commit/fd3e6d54da32a6d4cb59a13dac89640344df3c60))
* log steps and their timings with SMOLBENTO_LOG ([#261](https://github.com/pelotech/smolbento/issues/261)) ([10f2e4f](https://github.com/pelotech/smolbento/commit/10f2e4f69f0d435e8cb2e99125770404022197d6))


### Refactors

* **host-service:** restart the egress job without launchd's 10 s throttle ([#265](https://github.com/pelotech/smolbento/issues/265)) ([345c3c8](https://github.com/pelotech/smolbento/commit/345c3c8e9628031ea61d50be15aeef2321e02682))
* **kits:** start background hooks without the exec's stdio ([#262](https://github.com/pelotech/smolbento/issues/262)) ([6c66eb9](https://github.com/pelotech/smolbento/commit/6c66eb9a1d424e5566e7ab48a289c12c35ec31c6))
* share repeated kit, provision and egress code ([#263](https://github.com/pelotech/smolbento/issues/263)) ([e47c1d4](https://github.com/pelotech/smolbento/commit/e47c1d4acba68e63b62079394145794cd0d8b12a))


### Chores

* **deps:** update actions/create-github-app-token action to v3.4.0 ([#264](https://github.com/pelotech/smolbento/issues/264)) ([566996e](https://github.com/pelotech/smolbento/commit/566996e23d31056fbace00e1d8b668c51a32f6e7))
* **smolvm:** run smolvm 1.37.2 ([#258](https://github.com/pelotech/smolbento/issues/258)) ([b7a0529](https://github.com/pelotech/smolbento/commit/b7a0529bafea13e141fe66d2a7bbddaf29823081))

## [0.40.0](https://github.com/pelotech/smolbento/compare/v0.39.1...v0.40.0) (2026-11-25)


### Features

* **sandbox:** sbx@1 runtime-owned environment and a stable SANDBOX_ID ([#256](https://github.com/pelotech/smolbento/issues/256)) ([fbca416](https://github.com/pelotech/smolbento/commit/fbca4165e27cd7b17bc784b755dcd4da3335cbad))


### Bug Fixes

* **kits:** follow the kit spec at a4d6ca0 ([#253](https://github.com/pelotech/smolbento/issues/253)) ([a36aa82](https://github.com/pelotech/smolbento/commit/a36aa822a00ee35656ad41df9c178454efa6502c))
* **kits:** run hooks and chown as the user part of an image user:group ([#255](https://github.com/pelotech/smolbento/issues/255)) ([163c129](https://github.com/pelotech/smolbento/commit/163c129f9f083cf7293f33f0038fdbfaac561f7e))


### Chores

* **main:** release nix-kit 0.3.0 ([#257](https://github.com/pelotech/smolbento/issues/257)) ([9c0f91d](https://github.com/pelotech/smolbento/commit/9c0f91de3522ce8502f2ea97a3ca16db8e316a7b))

## [0.39.1](https://github.com/pelotech/smolbento/compare/v0.39.0...v0.39.1) (2026-11-24)


### Bug Fixes

* **kits:** kit.env.HOME, v2 install-hook credentials and the home hand-back ([#251](https://github.com/pelotech/smolbento/issues/251)) ([9641485](https://github.com/pelotech/smolbento/commit/9641485626af2049d27add4f5f045055680b21dd))


### Chores

* **smolvm:** run smolvm 1.37.1 ([#249](https://github.com/pelotech/smolbento/issues/249)) ([b00de29](https://github.com/pelotech/smolbento/commit/b00de29292da47a26b101a7301db5cb304bb4d92))


### Tests

* **e2e:** judge the wildcard allow by any HTTP answer, not a 2xx ([#250](https://github.com/pelotech/smolbento/issues/250)) ([51732cd](https://github.com/pelotech/smolbento/commit/51732cdebee0e2e9d82672e86ee920ce8c9d331a))

## [0.39.0](https://github.com/pelotech/smolbento/compare/v0.38.0...v0.39.0) (2026-11-24)


### Features

* **secrets:** bind a new service to a running hosted sandbox live ([#239](https://github.com/pelotech/smolbento/issues/239)) ([c95d20b](https://github.com/pelotech/smolbento/commit/c95d20b57a4aa0faa617685ee07db1a611ea31ae))


### Bug Fixes

* **egress:** a secret's host keeps its method and path rules ([#243](https://github.com/pelotech/smolbento/issues/243)) ([463232a](https://github.com/pelotech/smolbento/commit/463232a3804efbd88ecb254153823b27736d2887))
* **kits:** honor the workload image's user and WORKDIR ([#246](https://github.com/pelotech/smolbento/issues/246)) ([12f614d](https://github.com/pelotech/smolbento/commit/12f614d286107b935aa1c24bb1330ba0ab5f4795))
* **kits:** install-phase network rules work under allow-all; conformance checks network-policy ([#237](https://github.com/pelotech/smolbento/issues/237)) ([244ff13](https://github.com/pelotech/smolbento/commit/244ff139d4f1287469d04b28d590e23975b4ac39))
* **kits:** install-phase rules apply while stored, so kits with them get hosted egress ([#240](https://github.com/pelotech/smolbento/issues/240)) ([66f3876](https://github.com/pelotech/smolbento/commit/66f3876ec9d1158c9e260a0cde5a92606ece056e))
* **kits:** scope credentials to their phase and report unresolved secrets ([#248](https://github.com/pelotech/smolbento/issues/248)) ([81df865](https://github.com/pelotech/smolbento/commit/81df86539f80ab80b96c8c526707bd8d6a1bca68))
* **kits:** start a v3 workload only after the start's kit steps ([#245](https://github.com/pelotech/smolbento/issues/245)) ([c22af97](https://github.com/pelotech/smolbento/commit/c22af97b1cccc7e0a029ecb2ace8988043d6c5fe))
* **lifecycle:** rm --all and prune leave the shared kit builder ([#241](https://github.com/pelotech/smolbento/issues/241)) ([f699e23](https://github.com/pelotech/smolbento/commit/f699e238f01245de0d0233def71cf516c313d9e0))
* **lifecycle:** rm --all and prune remove only this setup's sandboxes ([#244](https://github.com/pelotech/smolbento/issues/244)) ([fc96c7a](https://github.com/pelotech/smolbento/commit/fc96c7aaefe347600a895da9d1f4f142f29880ea))
* **skills:** one skills store at every path, owned by the agent ([#247](https://github.com/pelotech/smolbento/issues/247)) ([64d72a6](https://github.com/pelotech/smolbento/commit/64d72a6ffdf6528588d74283303df28fdd147335))


### Tests

* **conformance:** claim four more capabilities and fix two kit bugs they found ([#242](https://github.com/pelotech/smolbento/issues/242)) ([bbe66cf](https://github.com/pelotech/smolbento/commit/bbe66cf902f393cba2e73ea3ecaba0527b030e8b))

## [0.38.0](https://github.com/pelotech/smolbento/compare/v0.37.0...v0.38.0) (2026-11-23)


### Features

* **egress:** method, path and query rules for hosted sandboxes ([#231](https://github.com/pelotech/smolbento/issues/231)) ([30f01cd](https://github.com/pelotech/smolbento/commit/30f01cda1323726376316d512472ad99555cefed))


### Bug Fixes

* **deps:** update rust crate rcgen to 0.14.0 ([#233](https://github.com/pelotech/smolbento/issues/233)) ([223bbfa](https://github.com/pelotech/smolbento/commit/223bbfaaf47b8322d7843731b65509f1a04834e8))
* **policy:** policy changes reach only this setup's sandboxes ([#234](https://github.com/pelotech/smolbento/issues/234)) ([a53eb1b](https://github.com/pelotech/smolbento/commit/a53eb1bf6628ef100bf449e6fecc32f0fb1caba3))
* **templates:** a sandbox made from a template runs its source's command ([#236](https://github.com/pelotech/smolbento/issues/236)) ([85fb885](https://github.com/pelotech/smolbento/commit/85fb885be0ec6182efdd29b5a4c674f75f1c31fc))


### Chores

* **deps:** lock file maintenance ([#226](https://github.com/pelotech/smolbento/issues/226)) ([c146a27](https://github.com/pelotech/smolbento/commit/c146a277a92ea72ed06a857f599fb6c97dac7b3a))
* **deps:** pin dependencies ([#232](https://github.com/pelotech/smolbento/issues/232)) ([ab724d8](https://github.com/pelotech/smolbento/commit/ab724d86df05b00b78150f6892512e6e4dd999a2))
* **egress:** build egress-front on the smolvm request-filter hook tag ([#228](https://github.com/pelotech/smolbento/issues/228)) ([07a8485](https://github.com/pelotech/smolbento/commit/07a8485dd25b68216d08c146df946f515eddf035))
* **smolvm:** run smolvm 1.37.0 and drop compatibility code ([#235](https://github.com/pelotech/smolbento/issues/235)) ([af8b7f2](https://github.com/pelotech/smolbento/commit/af8b7f2d93973abbc109376cf9f5f81e8d585fe0))


### Docs

* **agents:** run the fastest check first and each long test once ([#229](https://github.com/pelotech/smolbento/issues/229)) ([da50ca4](https://github.com/pelotech/smolbento/commit/da50ca486b338e499b8158d57eb93773b0dc03fb))

## [0.37.0](https://github.com/pelotech/smolbento/compare/v0.36.2...v0.37.0) (2026-11-23)


### Features

* **egress:** hosted credential swap behind network.egress ([#224](https://github.com/pelotech/smolbento/issues/224)) ([26668e7](https://github.com/pelotech/smolbento/commit/26668e706dfbeffc5246608eae2dac520a7099c7))
* **egress:** hosted egress enforces network rules and is the default ([#227](https://github.com/pelotech/smolbento/issues/227)) ([94b5be3](https://github.com/pelotech/smolbento/commit/94b5be32a54050611a847bc07bfd342169b4b147))

## [0.36.2](https://github.com/pelotech/smolbento/compare/v0.36.1...v0.36.2) (2026-11-22)


### Bug Fixes

* **deps:** update url to 2.5.9 for RUSTSEC-2026-0592 ([#222](https://github.com/pelotech/smolbento/issues/222)) ([77e513a](https://github.com/pelotech/smolbento/commit/77e513a797169d5a3168412d91be7f2d7b7a6bf9))

## [0.36.1](https://github.com/pelotech/smolbento/compare/v0.36.0...v0.36.1) (2026-11-22)


### Bug Fixes

* **bridge:** bound the processes login relays keep alive; rm stops them on Linux ([#218](https://github.com/pelotech/smolbento/issues/218)) ([eb8f54d](https://github.com/pelotech/smolbento/commit/eb8f54d460a965489b1e74579083951b7d0f2d88))
* **kits:** refuse lifecycle conflicts, name invalid group members, kit.env reads the container environment ([#221](https://github.com/pelotech/smolbento/issues/221)) ([ccc62f3](https://github.com/pelotech/smolbento/commit/ccc62f366167867645abacc75dbe790224b55b2b))
* **ssh-agent:** an install-only grant's guest socket goes when the install phase ends ([#220](https://github.com/pelotech/smolbento/issues/220)) ([23bbf9f](https://github.com/pelotech/smolbento/commit/23bbf9f6a44070dde28784a3ece5a497617c9adf))

## [0.36.0](https://github.com/pelotech/smolbento/compare/v0.35.0...v0.36.0) (2026-11-22)


### Features

* **kits:** kit mounts ls|rm; conformance claims host-mount@1 and lifecycle@1 ([#216](https://github.com/pelotech/smolbento/issues/216)) ([2f25c36](https://github.com/pelotech/smolbento/commit/2f25c3684ca2d1bc80342f9345ef28f131937b66))


### Bug Fixes

* **kits:** keep every declared capability version; run conformance at SPEC_COMMIT ([#214](https://github.com/pelotech/smolbento/issues/214)) ([21cd2fe](https://github.com/pelotech/smolbento/commit/21cd2fe6ec68f88314cc2a5269cd8e158c50b17a))
* **policy:** policy check reads URLs as sbx does and reports the closed host loopback ([#217](https://github.com/pelotech/smolbento/issues/217)) ([d5513f3](https://github.com/pelotech/smolbento/commit/d5513f370e54f310bb4e3115d15a7beb52cb336e))

## [0.35.0](https://github.com/pelotech/smolbento/compare/v0.34.0...v0.35.0) (2026-11-22)


### Features

* **secrets:** bind and revoke secrets in existing sandboxes live ([#210](https://github.com/pelotech/smolbento/issues/210)) ([10cdec7](https://github.com/pelotech/smolbento/commit/10cdec77c21d0ec7fcd818031fcc8418aa0e052a))


### Bug Fixes

* **env:** drop empty kit entries and refuse blank paths, as sbx does ([#213](https://github.com/pelotech/smolbento/issues/213)) ([d1fdf1f](https://github.com/pelotech/smolbento/commit/d1fdf1f2b6b98636bfe06a9d15dc393b14306246))
* **kits:** refuse malformed volume, host-mount, resources and credential requests ([#204](https://github.com/pelotech/smolbento/issues/204)) ([a1dbb00](https://github.com/pelotech/smolbento/commit/a1dbb00e9d2a9b9a1c2157c4221c8c7bdf12f4b1))
* **kits:** run a v3 startup hook without a user as the session user ([#211](https://github.com/pelotech/smolbento/issues/211)) ([0a6b113](https://github.com/pelotech/smolbento/commit/0a6b11329fbd59c0b7897822441c534d08778c82))
* **kits:** unset hook variables stay unset; agent-context@1 kept and neutralized ([#206](https://github.com/pelotech/smolbento/issues/206)) ([09581f7](https://github.com/pelotech/smolbento/commit/09581f7a5d0b1c95db1444655c81655c1ad1410e))
* **smolvm:** never signal a pid after its process is reaped ([#207](https://github.com/pelotech/smolbento/issues/207)) ([c2a109f](https://github.com/pelotech/smolbento/commit/c2a109fecc530a2f920055df329ba42a522e7123))
* **ssh:** a session that stops reading its input can't stall the connection ([#208](https://github.com/pelotech/smolbento/issues/208)) ([2a130b5](https://github.com/pelotech/smolbento/commit/2a130b592a7dd738c729d3517e20de8abc57ad03))


### Refactors

* one sandbox listing per command, atomic unit files, cached presets ([#212](https://github.com/pelotech/smolbento/issues/212)) ([eed0213](https://github.com/pelotech/smolbento/commit/eed021325af4aac7719f9d22a29b04d81868cb5f))


### Chores

* remove dead code, fix contradictory docs, skip a redundant CI job ([#209](https://github.com/pelotech/smolbento/issues/209)) ([5a05d9a](https://github.com/pelotech/smolbento/commit/5a05d9a4349e454293381d982a98d2573c691c8d))

## [0.34.0](https://github.com/pelotech/smolbento/compare/v0.33.4...v0.34.0) (2026-11-22)


### Features

* **kits:** start Docker for dockerd@1 in the runtime ([#199](https://github.com/pelotech/smolbento/issues/199)) ([9c406b3](https://github.com/pelotech/smolbento/commit/9c406b34c4fa4b658526574995215f5d7ad65058))


### Bug Fixes

* ask for the network policy on stderr like sbx; fork refreshes the parent's units ([#203](https://github.com/pelotech/smolbento/issues/203)) ([a949968](https://github.com/pelotech/smolbento/commit/a9499686bb3fcf5f2628988893cdb0430aa92be5))
* clipboard stall, hyphenated credential modes, two env-file panics ([#201](https://github.com/pelotech/smolbento/issues/201)) ([fcf8174](https://github.com/pelotech/smolbento/commit/fcf81745598942b6a00e70b9a679f129a5fa186e))
* keep secrets and skills on failed writes; kit inspect/validate agree with resolve ([#202](https://github.com/pelotech/smolbento/issues/202)) ([4e6c4b7](https://github.com/pelotech/smolbento/commit/4e6c4b763edef959ec94343a50ae802049d74386))

## [0.33.4](https://github.com/pelotech/smolbento/compare/v0.33.3...v0.33.4) (2026-11-21)


### Bug Fixes

* **kits:** the shipped docker kit only starts dockerd and provides nothing ([#197](https://github.com/pelotech/smolbento/issues/197)) ([8f10175](https://github.com/pelotech/smolbento/commit/8f101757e9e53ce2133e1f950df7cfaa3e69f52c))


### Chores

* **smolvm:** pin 1.36.1 ([#196](https://github.com/pelotech/smolbento/issues/196)) ([61e9e1b](https://github.com/pelotech/smolbento/commit/61e9e1b2ee25f1ca5f296e5db1d2772354b1db78))

## [0.33.3](https://github.com/pelotech/smolbento/compare/v0.33.2...v0.33.3) (2026-11-20)


### Bug Fixes

* harden secrets, ssh-agent, policy, serve and host-service edge cases ([#194](https://github.com/pelotech/smolbento/issues/194)) ([30234aa](https://github.com/pelotech/smolbento/commit/30234aaf1190ccd9b11cf91241bc23c6b0f36cfc))

## [0.33.2](https://github.com/pelotech/smolbento/compare/v0.33.1...v0.33.2) (2026-11-20)


### Chores

* run the release builds on the release PR and build changes; check darwin on every PR ([#189](https://github.com/pelotech/smolbento/issues/189)) ([2f101cc](https://github.com/pelotech/smolbento/commit/2f101ccfc6a6e548bfb602346472785c66f11cc8))


### Tests

* **e2e:** balance CI shards by duration and drop VM checks unit tests prove ([#193](https://github.com/pelotech/smolbento/issues/193)) ([2cb1bb7](https://github.com/pelotech/smolbento/commit/2cb1bb7898dca75421b1d77c29fb758caf0da62f))
* **e2e:** fix stale ignore reasons and comments; fail an unchecked host services test on CI ([#190](https://github.com/pelotech/smolbento/issues/190)) ([a864c2c](https://github.com/pelotech/smolbento/commit/a864c2cb724ff28a152f6b23e599ac25ea5762e6))
* **e2e:** pull images once, build the nix kit once, keep the builder ([#192](https://github.com/pelotech/smolbento/issues/192)) ([680eab2](https://github.com/pelotech/smolbento/commit/680eab2c6fa5728f1316651bda3ce9147935607a))

## [0.33.1](https://github.com/pelotech/smolbento/compare/v0.33.0...v0.33.1) (2026-11-20)


### Bug Fixes

* **smolvm:** download the pinned smolvm before the first smolvm call, whatever the command ([#187](https://github.com/pelotech/smolbento/issues/187)) ([f1bdee0](https://github.com/pelotech/smolbento/commit/f1bdee0c287aabc9cd1c4604f7edefbfc0c61658))

## [0.33.0](https://github.com/pelotech/smolbento/compare/v0.32.1...v0.33.0) (2026-11-20)


### Features

* **cli:** bento cp copies a directory out of a sandbox ([#184](https://github.com/pelotech/smolbento/issues/184)) ([a44ea84](https://github.com/pelotech/smolbento/commit/a44ea842747b884ba7efe84f8edf664dca5313ff))
* **kits:** apply credential@1 inject schemes in v3, and read v2 through v3 ([#185](https://github.com/pelotech/smolbento/issues/185)) ([37a85ec](https://github.com/pelotech/smolbento/commit/37a85ecdae0e577ce9472db9a635ce6041ea6521))
* **secret:** hand running sandboxes a new secret value at once ([#177](https://github.com/pelotech/smolbento/issues/177)) ([0a88c4e](https://github.com/pelotech/smolbento/commit/0a88c4e87069accfe16c68633a2bcf6dd8d1c799))


### Bug Fixes

* launch published v2 workloads, keep others' MCP rules on a failed create, and tidy ([#179](https://github.com/pelotech/smolbento/issues/179)) ([7a3714e](https://github.com/pelotech/smolbento/commit/7a3714e413dfa870935613760a9ef3c696e22332))


### Refactors

* **builder:** copy the kit in and the build out with machine files ([#178](https://github.com/pelotech/smolbento/issues/178)) ([2ad9c9c](https://github.com/pelotech/smolbento/commit/2ad9c9c590b3a1e216d6c18044825109bf6b6c44))
* **kits:** make Kit.v2 the one record of a kit's format ([#182](https://github.com/pelotech/smolbento/issues/182)) ([92d7bae](https://github.com/pelotech/smolbento/commit/92d7bae13cca3401d8f51f776c2a2613efc30190))
* **sandbox:** one definition of the recorded fields; two start layers ([#183](https://github.com/pelotech/smolbento/issues/183)) ([e43003a](https://github.com/pelotech/smolbento/commit/e43003afdd8f7341fb7b3bc2d09fd25c7fd5ef6f))
* share helpers, one policy rule check, simpler kit loading and cli cleanups ([#181](https://github.com/pelotech/smolbento/issues/181)) ([7099bf9](https://github.com/pelotech/smolbento/commit/7099bf948a61938f79638cda82729c772c2b9613))


### Chores

* **smolvm:** pin 1.35.5 ([#175](https://github.com/pelotech/smolbento/issues/175)) ([42090fd](https://github.com/pelotech/smolbento/commit/42090fd034d41beb64fd64eb520975a958788d8f))


### Tests

* share sandbox, policy, secret and capability fixtures ([#180](https://github.com/pelotech/smolbento/issues/180)) ([e506247](https://github.com/pelotech/smolbento/commit/e5062472ef99d5184ec5dc226230b26d628a7b3b))

## [0.32.1](https://github.com/pelotech/smolbento/compare/v0.32.0...v0.32.1) (2026-11-19)


### Bug Fixes

* **builder:** start dockerd before every build instead of trusting the first start ([#174](https://github.com/pelotech/smolbento/issues/174)) ([2e3405a](https://github.com/pelotech/smolbento/commit/2e3405ae86901fd60e373f9601fe942bfad9ef96))


### Tests

* **e2e:** trace creates in CI, and stop a hung test after 5 minutes ([#171](https://github.com/pelotech/smolbento/issues/171)) ([5fa356b](https://github.com/pelotech/smolbento/commit/5fa356bcdc070f3a743a2fdb7306748e97de0007))

## [0.32.0](https://github.com/pelotech/smolbento/compare/v0.31.1...v0.32.0) (2026-11-18)


### Features

* **kits:** expand kit references inside a capability's config before reading it ([#164](https://github.com/pelotech/smolbento/issues/164)) ([cbc3990](https://github.com/pelotech/smolbento/commit/cbc3990818339da989f107f211c9e17d6cf8ec78))
* **kits:** read capability groups and apply each whole or not at all ([#161](https://github.com/pelotech/smolbento/issues/161)) ([d8159ea](https://github.com/pelotech/smolbento/commit/d8159ea64d8d8a1f439bb919171a9e64c099e5dd))


### Refactors

* **kits:** build a v2 kit's hooks and files as v3 configs ([#167](https://github.com/pelotech/smolbento/issues/167)) ([0ee9177](https://github.com/pelotech/smolbento/commit/0ee9177b8c4d20f67f9064113196015b0ea8a7fd))
* **kits:** decide what kit add must recreate by capability type ([#165](https://github.com/pelotech/smolbento/issues/165)) ([cfadf91](https://github.com/pelotech/smolbento/commit/cfadf9164266b6f26b7a96a0735f201428846803))
* **kits:** read every v3 descriptor in its published form ([#166](https://github.com/pelotech/smolbento/issues/166)) ([3fddbe1](https://github.com/pelotech/smolbento/commit/3fddbe11bb400872a4590fd1c0effee741926b40))


### Chores

* **deps:** update cachix/install-nix-action action to v31.11.4 ([#163](https://github.com/pelotech/smolbento/issues/163)) ([0f0b48d](https://github.com/pelotech/smolbento/commit/0f0b48d88c551c174afd33b282a9ebb5fa820517))
* **deps:** update cachix/install-nix-action action to v31.11.5 ([#169](https://github.com/pelotech/smolbento/issues/169)) ([b701152](https://github.com/pelotech/smolbento/commit/b701152d10ed67045583f914e5a7323b2e88131a))


### Tests

* **e2e:** run every local-kit build test in the builder group ([#168](https://github.com/pelotech/smolbento/issues/168)) ([a7b4bc7](https://github.com/pelotech/smolbento/commit/a7b4bc74705be430b45f63d96a8dc221d01d46e8))

## [0.31.1](https://github.com/pelotech/smolbento/compare/v0.31.0...v0.31.1) (2026-11-17)


### Bug Fixes

* **kits:** lay out agent context as the kit spec's suite expects ([#157](https://github.com/pelotech/smolbento/issues/157)) ([ca28d3d](https://github.com/pelotech/smolbento/commit/ca28d3dae7082e0226f13eba50c6b339451839d3))
* **kits:** load kits the spec allows and check [@2](https://github.com/2) entries as it says ([#159](https://github.com/pelotech/smolbento/issues/159)) ([6491558](https://github.com/pelotech/smolbento/commit/6491558f84ccf42a414530ab036829f9e4612eab))


### Chores

* **smolvm:** pin 1.35.3 and drop the empty allow-list workaround ([#160](https://github.com/pelotech/smolbento/issues/160)) ([b0482a0](https://github.com/pelotech/smolbento/commit/b0482a0be157d225a10223120ecce0c8d01fa060))

## [0.31.0](https://github.com/pelotech/smolbento/compare/v0.30.0...v0.31.0) (2026-11-17)


### Features

* **kits:** write agent context to every agent file a kit names ([#153](https://github.com/pelotech/smolbento/issues/153)) ([21fbb04](https://github.com/pelotech/smolbento/commit/21fbb04a398c67800e793b00b85972abcdfae424))


### Bug Fixes

* **kits:** write agent-context@2 text into the agent file ([#152](https://github.com/pelotech/smolbento/issues/152)) ([07d83a9](https://github.com/pelotech/smolbento/commit/07d83a93cd40a6fb073e0ad7f347cd2c20351be2))


### Chores

* **deps:** accept the chrono and humantime unmaintained advisories ([#154](https://github.com/pelotech/smolbento/issues/154)) ([41ec4d0](https://github.com/pelotech/smolbento/commit/41ec4d0cc28b19873b4cb6001b67cca7d8ad6b69))
* **main:** release nix-kit 0.2.1 ([#156](https://github.com/pelotech/smolbento/issues/156)) ([36d515c](https://github.com/pelotech/smolbento/commit/36d515c4af503744164542bf70615e4823f228af))

## [0.30.0](https://github.com/pelotech/smolbento/compare/v0.29.1...v0.30.0) (2026-11-16)


### Features

* **cli:** approval options, HTTP rule removal, UDP checks and other sbx 0.53 flags ([#149](https://github.com/pelotech/smolbento/issues/149)) ([1e59e40](https://github.com/pelotech/smolbento/commit/1e59e40a6f62eea2ecad1e20bb2e6a015afcd0f0))
* **cli:** policy ls in sbx 0.53's layout, with its filters ([#148](https://github.com/pelotech/smolbento/issues/148)) ([071585f](https://github.com/pelotech/smolbento/commit/071585f1d48c687f16a3c10b87f0b7d52d3c6a8b))


### Bug Fixes

* **kits:** read a kit as v3 by its schemaVersion, as sbx does ([#151](https://github.com/pelotech/smolbento/issues/151)) ([61b0d33](https://github.com/pelotech/smolbento/commit/61b0d339719d9fd31b8f77065944e6a6ceb0bee8))


### Chores

* **deps:** update pre-commit hook kjanat/actionlint to v1.17.1 ([#146](https://github.com/pelotech/smolbento/issues/146)) ([13821e4](https://github.com/pelotech/smolbento/commit/13821e45e660cbcaa6805e1e76961a3b8d828de1))

## [0.29.1](https://github.com/pelotech/smolbento/compare/v0.29.0...v0.29.1) (2026-11-16)


### Bug Fixes

* **kits:** kit add refuses a kit that exports an argument as a variable ([#142](https://github.com/pelotech/smolbento/issues/142)) ([fa6f4ed](https://github.com/pelotech/smolbento/commit/fa6f4edca043dc6aa3d0f5d9a7989ed7d27a8e83))


### Refactors

* drop the 0.15 label shim and the non-Unix branches ([#145](https://github.com/pelotech/smolbento/issues/145)) ([a8ef95a](https://github.com/pelotech/smolbento/commit/a8ef95a0a1df0945d7aba8844bafd2c316d1013d))
* move six test modules out and split the args and registry files ([#141](https://github.com/pelotech/smolbento/issues/141)) ([2a8dd66](https://github.com/pelotech/smolbento/commit/2a8dd66ce6908e60b5c034f01d613b576840f2c3))
* share test helpers and remove duplicated code ([#144](https://github.com/pelotech/smolbento/issues/144)) ([bc4d599](https://github.com/pelotech/smolbento/commit/bc4d599a0024dcfb79782aecb20275291b67a23c))


### Chores

* **deps:** lock file maintenance ([#140](https://github.com/pelotech/smolbento/issues/140)) ([d616534](https://github.com/pelotech/smolbento/commit/d616534c9988323435b32f4c7e2895f824fe2688))

## [0.29.0](https://github.com/pelotech/smolbento/compare/v0.28.1...v0.29.0) (2026-11-15)


### Features

* **cli:** more sbx flags and aliases, help text for every argument, simpler output code ([#138](https://github.com/pelotech/smolbento/issues/138)) ([d530f2e](https://github.com/pelotech/smolbento/commit/d530f2edb3f4c2a888e1152fac42b2106740743f))
* **cli:** sbx's error format and --json on more commands; split tests and the usage guide ([#135](https://github.com/pelotech/smolbento/issues/135)) ([694d0f7](https://github.com/pelotech/smolbento/commit/694d0f75d430d8452d777b4af6d17d74b76e21ec))
* **kits:** a built-in git-signing kit ([#139](https://github.com/pelotech/smolbento/issues/139)) ([aedeab0](https://github.com/pelotech/smolbento/commit/aedeab0002282df7c95404293825383a13b7fbd3))


### Chores

* **main:** release nix-kit 0.2.0 ([#136](https://github.com/pelotech/smolbento/issues/136)) ([8fbbb6e](https://github.com/pelotech/smolbento/commit/8fbbb6ed87b74ba7d418e6fc92e0c03965744e04))

## [0.28.1](https://github.com/pelotech/smolbento/compare/v0.28.0...v0.28.1) (2026-11-15)


### Bug Fixes

* **kits:** no key prompt in Claude, one agent guide, quiet kit warnings ([#130](https://github.com/pelotech/smolbento/issues/130)) ([2b6b301](https://github.com/pelotech/smolbento/commit/2b6b301d76bace6015da896a7313fcf3f68c1f44))


### Chores

* **main:** release nix-kit 0.1.0 ([#129](https://github.com/pelotech/smolbento/issues/129)) ([4407340](https://github.com/pelotech/smolbento/commit/44073409d986ba2d5c9f4440239e5c562fabf09e))
* stop installing smolvm on the runners ([#134](https://github.com/pelotech/smolbento/issues/134)) ([505d0d9](https://github.com/pelotech/smolbento/commit/505d0d9dd21a852cea86ea159ad394d1e86d575e))


### Docs

* **readme:** a scripted demo GIF of bento run claude ([#132](https://github.com/pelotech/smolbento/issues/132)) ([3cf865d](https://github.com/pelotech/smolbento/commit/3cf865da5cebe2616210fa6665ee6fc080627042))

## [0.28.0](https://github.com/pelotech/smolbento/compare/v0.27.0...v0.28.0) (2026-11-15)


### Features

* bring a pinned smolvm and name the command bento ([#128](https://github.com/pelotech/smolbento/issues/128)) ([29a92e4](https://github.com/pelotech/smolbento/commit/29a92e42018dde49baa5410f9903f75389988699))
* built-in agents are sbx's published kits ([#126](https://github.com/pelotech/smolbento/issues/126)) ([85bddb6](https://github.com/pelotech/smolbento/commit/85bddb6981f4489d81a42197552095822e9922a8))


### Chores

* **deps:** pin dependencies ([#127](https://github.com/pelotech/smolbento/issues/127)) ([57a6e03](https://github.com/pelotech/smolbento/commit/57a6e03048aa1940052725d3572df00c000a096c))


### Tests

* faster, offline unit tests and no silent e2e passes ([#124](https://github.com/pelotech/smolbento/issues/124)) ([d10aa7b](https://github.com/pelotech/smolbento/commit/d10aa7bda1ef42e5b1e4a72cdc80ea20a87b30c8))

## [0.27.0](https://github.com/pelotech/smolbento/compare/v0.26.1...v0.27.0) (2026-11-15)


### Features

* sbx 0.51–0.53 parity and same-name folder fix ([#123](https://github.com/pelotech/smolbento/issues/123)) ([ed91121](https://github.com/pelotech/smolbento/commit/ed911217e075d28441456b28bf7ade879c84573a))


### Chores

* sign and check the nix kit with the released smolbento ([#121](https://github.com/pelotech/smolbento/issues/121)) ([8c08972](https://github.com/pelotech/smolbento/commit/8c08972da65f0cbd6524c3419edd1318c4b39b5f))

## [0.26.1](https://github.com/pelotech/smolbento/compare/v0.26.0...v0.26.1) (2026-11-14)


### Bug Fixes

* **kits:** keep release-please from rewriting nix.yaml ([#119](https://github.com/pelotech/smolbento/issues/119)) ([d5cc377](https://github.com/pelotech/smolbento/commit/d5cc377a758839709f6842f7a1e55a5ba49aad7b))


### Chores

* **main:** release nix-kit 0.0.1 ([#116](https://github.com/pelotech/smolbento/issues/116)) ([3ff5fcc](https://github.com/pelotech/smolbento/commit/3ff5fcca51c50b122fdc6c5f81193acb9084c736))
* **main:** release nix-kit 0.0.2 ([#120](https://github.com/pelotech/smolbento/issues/120)) ([c58c17d](https://github.com/pelotech/smolbento/commit/c58c17df917595faffc176b676231ea5e0977aea))

## [0.26.0](https://github.com/pelotech/smolbento/compare/v0.25.1...v0.26.0) (2026-11-14)


### Features

* **kits:** add the nix kit (Phase 8) ([#115](https://github.com/pelotech/smolbento/issues/115)) ([c0f3429](https://github.com/pelotech/smolbento/commit/c0f3429ab4f59ec0be212e9c2acdbcf8dbd909cf))

## [0.25.1](https://github.com/pelotech/smolbento/compare/v0.25.0...v0.25.1) (2026-11-14)


### Bug Fixes

* move to smolvm 1.35 and idmap fix ([#113](https://github.com/pelotech/smolbento/issues/113)) ([882e4fa](https://github.com/pelotech/smolbento/commit/882e4fa7bf150d276e230964752110bfada5302b))

## [0.25.0](https://github.com/pelotech/smolbento/compare/v0.24.0...v0.25.0) (2026-11-14)


### Features

* **ssh:** setup ssh and ssh NAME.sbx (5h) ([#111](https://github.com/pelotech/smolbento/issues/111)) ([57c96c1](https://github.com/pelotech/smolbento/commit/57c96c1bb42d17dd951b1c8c516c476f4ce2417e))

## [0.24.0](https://github.com/pelotech/smolbento/compare/v0.23.0...v0.24.0) (2026-11-14)


### Features

* **sandbox:** serve the SSH agent and bridge for the sandbox's life, and run a workload's Entrypoint at boot ([#109](https://github.com/pelotech/smolbento/issues/109)) ([d5e78f6](https://github.com/pelotech/smolbento/commit/d5e78f6d7232fa22f96f913e55b6fa12cb46339d))

## [0.23.0](https://github.com/pelotech/smolbento/compare/v0.22.1...v0.23.0) (2026-11-14)


### Features

* **ssh-agent:** ssh-agent@1 authenticate limits (5g) ([#108](https://github.com/pelotech/smolbento/issues/108)) ([75d5f31](https://github.com/pelotech/smolbento/commit/75d5f315bb47f2a3e7b706323a1e13d1f0dd843d))


### Refactors

* **sandbox:** map the workspace through smolvm instead of remapping uids ([#105](https://github.com/pelotech/smolbento/issues/105)) ([36d20e3](https://github.com/pelotech/smolbento/commit/36d20e3a5e80d3a343eaf692ea06a071d32dbaab))


### Docs

* make the docs concise and direct ([#107](https://github.com/pelotech/smolbento/issues/107)) ([06be613](https://github.com/pelotech/smolbento/commit/06be613c66438f653a7d380a2d0de58ef13dc836))

## [0.22.1](https://github.com/pelotech/smolbento/compare/v0.22.0...v0.22.1) (2026-11-13)


### Refactors

* remaining project review cleanups ([#103](https://github.com/pelotech/smolbento/issues/103)) ([aa24eab](https://github.com/pelotech/smolbento/commit/aa24eabd4890d20c8d88380d73cdd74e7731f080))

## [0.22.0](https://github.com/pelotech/smolbento/compare/v0.21.0...v0.22.0) (2026-11-13)


### Features

* **kits:** kit.requireSignature and kit.trustedSigners ([#101](https://github.com/pelotech/smolbento/issues/101)) ([2fe3d9a](https://github.com/pelotech/smolbento/commit/2fe3d9a694edfc8b6d05dac31a14a9691b0c58f2))

## [0.21.0](https://github.com/pelotech/smolbento/compare/v0.20.1...v0.21.0) (2026-11-13)


### Features

* **kit:** kit pack, push and pull for v2 kits ([#98](https://github.com/pelotech/smolbento/issues/98)) ([91c22b1](https://github.com/pelotech/smolbento/commit/91c22b1e455912501879bfd6632402eb6d1a29e7))
* **kit:** kit sign, kit verify and kit push --sign ([#100](https://github.com/pelotech/smolbento/issues/100)) ([3e6a72c](https://github.com/pelotech/smolbento/commit/3e6a72cf7d2eebd172e78cd445d54b7be760aa4d))

## [0.20.1](https://github.com/pelotech/smolbento/compare/v0.20.0...v0.20.1) (2026-11-13)


### Bug Fixes

* **kits:** read an existing directory as a kit without ./ where only a kit goes ([#96](https://github.com/pelotech/smolbento/issues/96)) ([57b1f34](https://github.com/pelotech/smolbento/commit/57b1f3450f6dac90a8cbcc2660333d41f4bf5928))

## [0.20.0](https://github.com/pelotech/smolbento/compare/v0.19.1...v0.20.0) (2026-11-13)


### Features

* **env:** read-only env files, fuse: false, MCP reachability, kit add format check ([#94](https://github.com/pelotech/smolbento/issues/94)) ([681aa48](https://github.com/pelotech/smolbento/commit/681aa48cab7a66ecbe54520a8ed67bc27a073671))

## [0.19.1](https://github.com/pelotech/smolbento/compare/v0.19.0...v0.19.1) (2026-11-13)


### Bug Fixes

* **kits:** expand a kit variable's reference to itself, as sbx does ([#92](https://github.com/pelotech/smolbento/issues/92)) ([5c7422f](https://github.com/pelotech/smolbento/commit/5c7422f99339527d76412a6920ff379f989edba8))

## [0.19.0](https://github.com/pelotech/smolbento/compare/v0.18.0...v0.19.0) (2026-11-13)


### Features

* retire gemini, read published v2 kits, finish sbxenv.yaml bindings and mcp ([#90](https://github.com/pelotech/smolbento/issues/90)) ([a668e95](https://github.com/pelotech/smolbento/commit/a668e95c9264a2defaf979a40597e65d9994f153))

## [0.18.0](https://github.com/pelotech/smolbento/compare/v0.17.1...v0.18.0) (2026-11-13)


### Features

* **env:** pass arguments after -- to env run, as sbx does ([#88](https://github.com/pelotech/smolbento/issues/88)) ([0210f05](https://github.com/pelotech/smolbento/commit/0210f0502abf71fd0592396aad143ccb41dfcb8c))

## [0.17.1](https://github.com/pelotech/smolbento/compare/v0.17.0...v0.17.1) (2026-11-13)


### Bug Fixes

* **env:** match sbx on ports, file sets and lifecycle output; split e2e over three runners ([#86](https://github.com/pelotech/smolbento/issues/86)) ([dd4eba8](https://github.com/pelotech/smolbento/commit/dd4eba8780338d772f3c78d1948bfd6188694f99))

## [0.17.0](https://github.com/pelotech/smolbento/compare/v0.16.0...v0.17.0) (2026-11-13)


### Features

* **env:** lifecycle, registries, entrypoint and cmd in sbxenv.yaml ([#84](https://github.com/pelotech/smolbento/issues/84)) ([66f6c82](https://github.com/pelotech/smolbento/commit/66f6c82a468fa12d919ebc95ad8d030b17eb7346))

## [0.16.0](https://github.com/pelotech/smolbento/compare/v0.15.3...v0.16.0) (2026-11-12)


### Features

* **env:** add env plan and remember approvals ([#82](https://github.com/pelotech/smolbento/issues/82)) ([f538ea1](https://github.com/pelotech/smolbento/commit/f538ea15c7093a6b740316cc9219d59a9875cb4a))

## [0.15.3](https://github.com/pelotech/smolbento/compare/v0.15.2...v0.15.3) (2026-11-12)


### Bug Fixes

* check MCP selections early, refuse mixed v2/v3 kits, clearer hints ([#81](https://github.com/pelotech/smolbento/issues/81)) ([35f4b00](https://github.com/pelotech/smolbento/commit/35f4b00a7631859c30d2accc6e582a9b4658b551))
* match sbx on failed creates and closed terminals ([#79](https://github.com/pelotech/smolbento/issues/79)) ([f54f1bf](https://github.com/pelotech/smolbento/commit/f54f1bf7d961d856a3232d9f4603c9f318eb1ece))

## [0.15.2](https://github.com/pelotech/smolbento/compare/v0.15.1...v0.15.2) (2026-11-12)


### Bug Fixes

* keep error hints, close run's early returns, and give MCP secrets their own label ([#75](https://github.com/pelotech/smolbento/issues/75)) ([2a05e5f](https://github.com/pelotech/smolbento/commit/2a05e5f9d92e1e0b379e564852c6f85bb1bcefc7))
* **kits:** export a v3 kit argument that declares env ([#78](https://github.com/pelotech/smolbento/issues/78)) ([46cde51](https://github.com/pelotech/smolbento/commit/46cde51d4a8f342ffcba155ad4e2b36cabd19aeb))


### Chores

* build the release targets on pull requests; pin the cross-compile image ([#76](https://github.com/pelotech/smolbento/issues/76)) ([76794ac](https://github.com/pelotech/smolbento/commit/76794ac27ace0947580ae078d82fd8cc61858425))

## [0.15.1](https://github.com/pelotech/smolbento/compare/v0.15.0...v0.15.1) (2026-11-12)


### Bug Fixes

* **release:** match cargo-zigbuild rustc version to the Nix dev shell ([#73](https://github.com/pelotech/smolbento/issues/73)) ([2b9ce39](https://github.com/pelotech/smolbento/commit/2b9ce394823eb4e95915642621855d6911ac7203))

## [0.15.0](https://github.com/pelotech/smolbento/compare/v0.14.0...v0.15.0) (2026-11-12)


### Features

* **mcp:** static MCP servers (sbt mcp, --static-mcp) ([#72](https://github.com/pelotech/smolbento/issues/72)) ([9a02769](https://github.com/pelotech/smolbento/commit/9a02769b486ca0621b35924408128d5c248e7916))


### Bug Fixes

* run and create cleanups, input checks, error hints and sbx/bento completions ([#70](https://github.com/pelotech/smolbento/issues/70)) ([fbd2b0a](https://github.com/pelotech/smolbento/commit/fbd2b0ad9eb791fcf356775accfb121b5b77ed79))

## [0.14.0](https://github.com/pelotech/smolbento/compare/v0.13.0...v0.14.0) (2026-11-12)


### Features

* require smolvm 1.34.1 and stream plain exec output ([#67](https://github.com/pelotech/smolbento/issues/67)) ([3493942](https://github.com/pelotech/smolbento/commit/34939428368e6fd0a761b9152fce05869172785d))


### Bug Fixes

* guard approval denies and refuse a non-private bridge socket directory ([#69](https://github.com/pelotech/smolbento/issues/69)) ([bc4bcb4](https://github.com/pelotech/smolbento/commit/bc4bcb4b3fb12e18865883c3dbb72efcf4b321f3))
* **run:** forget the sandbox's policy and secrets on --rm ([#53](https://github.com/pelotech/smolbento/issues/53)) ([05b0e14](https://github.com/pelotech/smolbento/commit/05b0e145d0e895fede3ab90fb290bfe3c5e6e3d7))


### Refactors

* decouple cli from domain modules and remove duplication ([#68](https://github.com/pelotech/smolbento/issues/68)) ([0ae8d45](https://github.com/pelotech/smolbento/commit/0ae8d4530a55cb5cfd04448ba0e39b2082515f97))
* **kits:** split resolve_for and apply into named steps ([#59](https://github.com/pelotech/smolbento/issues/59)) ([1c19de1](https://github.com/pelotech/smolbento/commit/1c19de103ae2ce0a0f31fc7ae22987b8629d82df))
* move Ctx out of cli and split lifecycle.rs ([#58](https://github.com/pelotech/smolbento/issues/58)) ([135fef6](https://github.com/pelotech/smolbento/commit/135fef613f6b7e4595e300d1e639d44d2acbc752))
* small cleanups from the project review ([#57](https://github.com/pelotech/smolbento/issues/57)) ([e8dab3c](https://github.com/pelotech/smolbento/commit/e8dab3c74695532750cc5f7869852f2561709f62))


### Chores

* **deps:** lock file maintenance ([#63](https://github.com/pelotech/smolbento/issues/63)) ([7513714](https://github.com/pelotech/smolbento/commit/7513714183dc36be3a0707645ae58eb56df3e2c3))
* **deps:** update cachix/install-nix-action action to v31.11.3 ([#60](https://github.com/pelotech/smolbento/issues/60)) ([c310c1a](https://github.com/pelotech/smolbento/commit/c310c1a77bb7982932188a7caf69c73d30a6add1))
* **deps:** update dependency smol-machines/smolvm to v1.33.0 ([#61](https://github.com/pelotech/smolbento/issues/61)) ([2c8500f](https://github.com/pelotech/smolbento/commit/2c8500f4409fff23fcc2ec63a5d7d15ee218760b))
* **deps:** update docker/sandbox-templates docker tag ([#62](https://github.com/pelotech/smolbento/issues/62)) ([18e4225](https://github.com/pelotech/smolbento/commit/18e4225b149273e7d3ec2cf001793bd2003d1650))
* **deps:** update pre-commit hook zizmorcore/zizmor-pre-commit to v1.32.0 ([#64](https://github.com/pelotech/smolbento/issues/64)) ([ddee5d1](https://github.com/pelotech/smolbento/commit/ddee5d113c35c281a5f3b656ddb543e76feabed6))
* **deps:** update rust crate toml to v1.2.0 ([#65](https://github.com/pelotech/smolbento/issues/65)) ([8f7a8be](https://github.com/pelotech/smolbento/commit/8f7a8be6c1a0e05e5f7fb5b78137aa3d6dcb82ee))
* **deps:** update sigstore/cosign-installer action to v4.1.3 ([#66](https://github.com/pelotech/smolbento/issues/66)) ([8f7a2ea](https://github.com/pelotech/smolbento/commit/8f7a2ea3acfdba7167e9dedf9c564c655e59ec99))


### Docs

* **agents:** record the smolvm behaviour smolbento relies on ([#51](https://github.com/pelotech/smolbento/issues/51)) ([20c2350](https://github.com/pelotech/smolbento/commit/20c2350368c79cf1c7a7b92ff2eda1b49524f560))


### Tests

* **e2e:** push the host-mount kit instead of building it ([#54](https://github.com/pelotech/smolbento/issues/54)) ([c4482b3](https://github.com/pelotech/smolbento/commit/c4482b3851bfccd830198459092c469ed14e9f8b))
* read prompt answers through Ctx so prompts can be tested ([#56](https://github.com/pelotech/smolbento/issues/56)) ([23c62ee](https://github.com/pelotech/smolbento/commit/23c62ee14788a94493c3f56a84b855118fc1fe30))
* TestEnv helpers and Kit::new ([#55](https://github.com/pelotech/smolbento/issues/55)) ([2330868](https://github.com/pelotech/smolbento/commit/2330868ed8c6c05ed9f76d3f9a8f752790afd5a6))

## [0.13.0](https://github.com/pelotech/smolbento/compare/v0.12.0...v0.13.0) (2026-10-31)


### Features

* **template:** save, list, remove and load templates, and run from them with -t ([#48](https://github.com/pelotech/smolbento/issues/48)) ([074664b](https://github.com/pelotech/smolbento/commit/074664b249392268892ec1c8d5ce23d35c3d9c99))


### Bug Fixes

* **kits:** drop qualified deny rules on network-policy@2 host-only fallback ([#49](https://github.com/pelotech/smolbento/issues/49)) ([f2e14cd](https://github.com/pelotech/smolbento/commit/f2e14cdf49b83751952a77e816d96600450d9c65))

## [0.12.0](https://github.com/pelotech/smolbento/compare/v0.11.0...v0.12.0) (2026-10-29)


### Features

* **skills:** agent skills store, --skills modes and kit skill capabilities ([#45](https://github.com/pelotech/smolbento/issues/45)) ([89ae87b](https://github.com/pelotech/smolbento/commit/89ae87bd0d5fc44a6c9c2ba901dd4099e6c2ef08))

## [0.11.0](https://github.com/pelotech/smolbento/compare/v0.10.1...v0.11.0) (2026-10-29)


### Features

* keep agent images cached for new sandboxes ([#43](https://github.com/pelotech/smolbento/issues/43)) ([6bfb526](https://github.com/pelotech/smolbento/commit/6bfb52636f17f9de1e976d771fa7a3c303e04372))

## [0.10.1](https://github.com/pelotech/smolbento/compare/v0.10.0...v0.10.1) (2026-10-29)


### Bug Fixes

* open the host browser for agent logins and keep links clickable ([#41](https://github.com/pelotech/smolbento/issues/41)) ([af96f5f](https://github.com/pelotech/smolbento/commit/af96f5f231a6a055bf9975896d22c8317a661237))

## [0.10.0](https://github.com/pelotech/smolbento/compare/v0.9.0...v0.10.0) (2026-10-29)


### Features

* filtered SSH agent forwarding (Phase 5b) ([#39](https://github.com/pelotech/smolbento/issues/39)) ([010eae3](https://github.com/pelotech/smolbento/commit/010eae3afd6a5eadeacd2771a5851f619b67a15b))

## [0.9.0](https://github.com/pelotech/smolbento/compare/v0.8.0...v0.9.0) (2026-10-29)


### Features

* browser and clipboard bridge while attached (Phase 5e) ([#37](https://github.com/pelotech/smolbento/issues/37)) ([6bb8a48](https://github.com/pelotech/smolbento/commit/6bb8a48f3af82e7e931854eb86509b103f4d39ac))

## [0.8.0](https://github.com/pelotech/smolbento/compare/v0.7.0...v0.8.0) (2026-10-28)


### Features

* progress output while creating sandboxes, and sbx aliases ([#34](https://github.com/pelotech/smolbento/issues/34)) ([f2894ce](https://github.com/pelotech/smolbento/commit/f2894ce2309b1af3caf0d10ffd171b1bfdacb093))


### Bug Fixes

* **kits:** copy binary files from a kit's files/ directory ([#35](https://github.com/pelotech/smolbento/issues/35)) ([a570439](https://github.com/pelotech/smolbento/commit/a570439d4dadf18cbe10a071a82bbc416126c7eb))

## [0.7.0](https://github.com/pelotech/smolbento/compare/v0.6.0...v0.7.0) (2026-10-28)


### Features

* kit host mounts, --mount and inspect (Phase 5a) ([#31](https://github.com/pelotech/smolbento/issues/31)) ([be321de](https://github.com/pelotech/smolbento/commit/be321debdd18aa0c64fb75b34868464ba1ae1413))


### Docs

* move trailing comments off install command lines so zsh paste works ([#33](https://github.com/pelotech/smolbento/issues/33)) ([cc15008](https://github.com/pelotech/smolbento/commit/cc15008271c7545b77bccf9a9c79a1f296709780))

## [0.6.0](https://github.com/pelotech/smolbento/compare/v0.5.0...v0.6.0) (2026-10-28)


### Features

* host services via localhost policy rules (Phase 4c) ([#30](https://github.com/pelotech/smolbento/issues/30)) ([0545dc9](https://github.com/pelotech/smolbento/commit/0545dc94b5ef5630f08e800ebcef002f8d57187d))
* registry logins for host pulls and the kit builder ([#28](https://github.com/pelotech/smolbento/issues/28)) ([fc91d95](https://github.com/pelotech/smolbento/commit/fc91d95d87dd9564df11a0493e2e9dbcc96ba0a2))


### Tests

* **e2e:** reach httpbin.org instead of example.com ([#27](https://github.com/pelotech/smolbento/issues/27)) ([d8833b9](https://github.com/pelotech/smolbento/commit/d8833b93dfa4e6e490c136469aa95e0ea5343f83))

## [0.5.0](https://github.com/pelotech/smolbento/compare/v0.4.0...v0.5.0) (2026-10-28)


### Features

* add sbx environment files (Phase 4b) ([#25](https://github.com/pelotech/smolbento/issues/25)) ([17bb335](https://github.com/pelotech/smolbento/commit/17bb335d6f164e8870ad34b9437efa34ecc2704f))
* add sbx kits (Phase 4a) with measured sbx parity ([#23](https://github.com/pelotech/smolbento/issues/23)) ([4f88b60](https://github.com/pelotech/smolbento/commit/4f88b60c483a474a80241992f950e13690fdb1c8))


### Bug Fixes

* **deps:** update rust crate base64 to 0.23.0 ([#24](https://github.com/pelotech/smolbento/issues/24)) ([36b9908](https://github.com/pelotech/smolbento/commit/36b99089f1ca18b831b64a5d72a9a82d3f721937))


### Chores

* **deps:** update dependency sigstore/cosign to v3.1.4 ([#21](https://github.com/pelotech/smolbento/issues/21)) ([9eccbf2](https://github.com/pelotech/smolbento/commit/9eccbf22295480262db0d58460e0c66571faac12))
* **deps:** update swatinem/rust-cache action to v2.9.3 ([#20](https://github.com/pelotech/smolbento/issues/20)) ([2a4ac56](https://github.com/pelotech/smolbento/commit/2a4ac562f1d9aec2c9a7b702a0e3c4bddd99a3c1))
* require smolvm 1.32.4 ([#26](https://github.com/pelotech/smolbento/issues/26)) ([e3634b9](https://github.com/pelotech/smolbento/commit/e3634b9ac80fc5605b80d6993d00ff9d12f29fa0))

## [0.4.0](https://github.com/pelotech/smolbento/compare/v0.3.0...v0.4.0) (2026-10-27)


### Features

* add sbt fork for copy-on-write sandbox copies ([#18](https://github.com/pelotech/smolbento/issues/18)) ([b12ef71](https://github.com/pelotech/smolbento/commit/b12ef7135ea89abf32df282b32208b7f04785387))

## [0.3.0](https://github.com/pelotech/smolbento/compare/v0.2.1...v0.3.0) (2026-10-27)


### Features

* add clone mode (run/create --clone) ([#17](https://github.com/pelotech/smolbento/issues/17)) ([90021dd](https://github.com/pelotech/smolbento/commit/90021dd5f99ef222d16a2b5ce33e8133cffee743))


### Bug Fixes

* stop sandboxes from reaching services on the host's localhost ([#15](https://github.com/pelotech/smolbento/issues/15)) ([a590ca5](https://github.com/pelotech/smolbento/commit/a590ca5dbf7ccbb46a6702c4499c31b572155348))

## [0.2.1](https://github.com/pelotech/smolbento/compare/v0.2.0...v0.2.1) (2026-10-27)


### Bug Fixes

* make --deny-network add per-sandbox deny rules, as in sbx ([#13](https://github.com/pelotech/smolbento/issues/13)) ([66730ce](https://github.com/pelotech/smolbento/commit/66730cebc518635f8f1288f84193857b99a74278))

## [0.2.0](https://github.com/pelotech/smolbento/compare/v0.1.1...v0.2.0) (2026-10-27)


### Features

* add network policy, secrets and ports ([#12](https://github.com/pelotech/smolbento/issues/12)) ([dac3bb0](https://github.com/pelotech/smolbento/commit/dac3bb05297ea7218ef3a3fea25740804e438981))


### Chores

* **deps:** update actions/create-github-app-token action to v3.3.0 ([#11](https://github.com/pelotech/smolbento/issues/11)) ([2eda4df](https://github.com/pelotech/smolbento/commit/2eda4dff7275992645b3d0f58da1b2e3fa40ec4e))
* dispatch homebrew-tap formula bump on release ([#9](https://github.com/pelotech/smolbento/issues/9)) ([0f7fe60](https://github.com/pelotech/smolbento/commit/0f7fe60a1eecdf86763ba57ea56e2ef82c34ea13))

## [0.1.1](https://github.com/pelotech/smolbento/compare/v0.1.0...v0.1.1) (2026-10-26)


### Bug Fixes

* **cli:** exit quietly when stdout is closed instead of panicking ([#5](https://github.com/pelotech/smolbento/issues/5)) ([f244d8c](https://github.com/pelotech/smolbento/commit/f244d8cc1fb0f750b0d9f46dbca4b18363777716))
* **release:** check the macOS ad-hoc signature without rcodesign verify ([#6](https://github.com/pelotech/smolbento/issues/6)) ([ec86a17](https://github.com/pelotech/smolbento/commit/ec86a1727041eb7ec2dfebfebbb5977124b5ca37))


### Chores

* cancel superseded PR runs, skip Rust jobs on docs-only changes, cache cargo ([#8](https://github.com/pelotech/smolbento/issues/8)) ([ec76791](https://github.com/pelotech/smolbento/commit/ec767915b12ef8d5cebd1f1bd593c70fc08413f5))

## 0.1.0 (2026-10-26)


### Features

* initial smolbento with sbx-compatible core lifecycle ([e38b47b](https://github.com/pelotech/smolbento/commit/e38b47bee83298c636ba1433d2c8bba36b8ae5a0))


### Bug Fixes

* **deps:** update rust crate serde-saphyr to v2 ([#3](https://github.com/pelotech/smolbento/issues/3)) ([9daa723](https://github.com/pelotech/smolbento/commit/9daa723f3acda6cefdfda2a6f34e8f2f18c5def5))


### Chores

* **deps:** update dependency sigstore/cosign to v3 ([#2](https://github.com/pelotech/smolbento/issues/2)) ([8233443](https://github.com/pelotech/smolbento/commit/82334430b00dc9c6c79d22c49db11261acb1ad79))

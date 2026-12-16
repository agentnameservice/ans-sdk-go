# Changelog

## [0.3.0](https://github.com/agentnameservice/ans-sdk-go/compare/v0.2.0...v0.3.0) (2026-12-16)


### ⚠ BREAKING CHANGES

* **models:** support Transparency Log schema V2 badges and events ([#43](https://github.com/agentnameservice/ans-sdk-go/issues/43))

### Features

* **models:** support Transparency Log schema V2 badges and events ([#43](https://github.com/agentnameservice/ans-sdk-go/issues/43)) ([3c14124](https://github.com/agentnameservice/ans-sdk-go/commit/3c14124f11d74cfab85c441ef33fd6422b8ab1ce))


### Documentation

* **examples:** add verify-then-connect demo and README recording ([#110](https://github.com/agentnameservice/ans-sdk-go/issues/110)) ([c91f243](https://github.com/agentnameservice/ans-sdk-go/commit/c91f2433d897f37aa47ed26dc9353de5b1710728))


### Miscellaneous

* adopt ANS governance and contribution licensing ([#98](https://github.com/agentnameservice/ans-sdk-go/issues/98)) ([a36e019](https://github.com/agentnameservice/ans-sdk-go/commit/a36e0195b2dce5ece80c1c992bc72b686409fa5d))
* **deps:** bump actions/setup-go ([#109](https://github.com/agentnameservice/ans-sdk-go/issues/109)) ([8025b79](https://github.com/agentnameservice/ans-sdk-go/commit/8025b79812ecc9423291e804fa69595aa887862a))

## [0.2.0](https://github.com/agentnameservice/ans-sdk-go/compare/v0.1.20...v0.2.0) (2026-11-05)


### ⚠ BREAKING CHANGES

* **cli:** badge no longer infers the transparency log URL from --base-url; set --transparency-url or ANS_TRANSPARENCY_URL.

### Bug Fixes

* **cli:** badge needs an explicit transparency log URL; DNS record counts; host search docs ([#95](https://github.com/agentnameservice/ans-sdk-go/issues/95)) ([27084d5](https://github.com/agentnameservice/ans-sdk-go/commit/27084d5b2016624dc43f88c3097f03ed7e39eaa5))


### Miscellaneous

* **deps:** bump github.com/fxamacker/cbor/v2 from 2.9.6 to 2.10.0 ([#105](https://github.com/agentnameservice/ans-sdk-go/issues/105)) ([c411918](https://github.com/agentnameservice/ans-sdk-go/commit/c41191835d75675b52dc626691959be4a8f7f1b9))
* **deps:** bump goreleaser/goreleaser-action from 7.2.3 to 7.3.0 ([#94](https://github.com/agentnameservice/ans-sdk-go/issues/94)) ([725c1e4](https://github.com/agentnameservice/ans-sdk-go/commit/725c1e4b428a9277f3073f2d624ce67a2ae5e3e8))

## [0.1.20](https://github.com/agentnameservice/ans-sdk-go/compare/v0.1.19...v0.1.20) (2026-10-15)


### Features

* **cli:** accept bearer tokens via ANS_TOKEN or --token-file; deprecate --oauth-token ([#92](https://github.com/agentnameservice/ans-sdk-go/issues/92)) ([037064c](https://github.com/agentnameservice/ans-sdk-go/commit/037064cc4382d27ed6b67448cf8f0527c5cb7ac8))


### Miscellaneous

* **deps:** bump actions/upload-artifact from 7.0.1 to 7.0.2 ([#89](https://github.com/agentnameservice/ans-sdk-go/issues/89)) ([d1de724](https://github.com/agentnameservice/ans-sdk-go/commit/d1de724a1123120c219621acc24a3e662d959cd3))
* **deps:** bump github.com/fxamacker/cbor/v2 from 2.9.4 to 2.9.6 ([#88](https://github.com/agentnameservice/ans-sdk-go/issues/88)) ([14176de](https://github.com/agentnameservice/ans-sdk-go/commit/14176dec3d7f3d2f05c482c4fbf37441efa83839))

## [0.1.19](https://github.com/agentnameservice/ans-sdk-go/compare/v0.1.18...v0.1.19) (2026-10-01)


### Features

* **scitt:** fetch and verify the log's signed checkpoint ([#86](https://github.com/agentnameservice/ans-sdk-go/issues/86)) ([3333efb](https://github.com/agentnameservice/ans-sdk-go/commit/3333efbd31b6cbfefd7d748d242309af03036427))


### Miscellaneous

* **deps:** bump github.com/fxamacker/cbor/v2 from 2.9.3 to 2.9.4 ([#85](https://github.com/agentnameservice/ans-sdk-go/issues/85)) ([0cdacf1](https://github.com/agentnameservice/ans-sdk-go/commit/0cdacf1d56ce228e4503d1995d840d07771efc32))

## [0.1.18](https://github.com/agentnameservice/ans-sdk-go/compare/v0.1.17...v0.1.18) (2026-09-17)


### Features

* **auth:** add OAuth 2.0 bearer token support to SDK and CLI ([#60](https://github.com/agentnameservice/ans-sdk-go/issues/60)) ([92a3dd4](https://github.com/agentnameservice/ans-sdk-go/commit/92a3dd4bbbc63502b9974ce586f4de7cbd903c50))
* **cli:** EC identity keys by default, --csr-type, and CSR preflight validation ([#83](https://github.com/agentnameservice/ans-sdk-go/issues/83)) ([657e67c](https://github.com/agentnameservice/ans-sdk-go/commit/657e67cfd4d076e34d232f4489c9ca76e16eb4d5))
* **client:** add V2 API lane and DNS discovery profiles support ([#63](https://github.com/agentnameservice/ans-sdk-go/issues/63)) ([e14cc03](https://github.com/agentnameservice/ans-sdk-go/commit/e14cc03c1012d6d0013087f5b9de50f1b63a0fc4))
* **cli:** surface 422 details, add description ([#73](https://github.com/agentnameservice/ans-sdk-go/issues/73)) ([e60e18d](https://github.com/agentnameservice/ans-sdk-go/commit/e60e18dcf2b7ca940975df6c693cc523ee95353b))
* **pop:** application-layer agent authentication without mTLS (DPoP + SCITT) ([#68](https://github.com/agentnameservice/ans-sdk-go/issues/68)) ([1b9f6ec](https://github.com/agentnameservice/ans-sdk-go/commit/1b9f6ec5588b3b38918ba7b99b9f30fe65535695))


### Bug Fixes

* **cli:** surface pending DNS records with verify-dns guidance in status output ([#79](https://github.com/agentnameservice/ans-sdk-go/issues/79)) ([9d91dbf](https://github.com/agentnameservice/ans-sdk-go/commit/9d91dbf8c8753986d7280b310bc09739ff1e52bf))
* **cli:** the --metadata-url help suggests a relative URL the RA rejects ([#78](https://github.com/agentnameservice/ans-sdk-go/issues/78)) ([319b267](https://github.com/agentnameservice/ans-sdk-go/commit/319b26795859e38d149af2e74a440f08cab1989f))
* **verify:** honor TLSA selector and matching type in DANE verification ([#71](https://github.com/agentnameservice/ans-sdk-go/issues/71)) ([73910a1](https://github.com/agentnameservice/ans-sdk-go/commit/73910a10325903799bf8a85721bb60b51603761b))


### Documentation

* adopt DCO and AI-disclosure contribution policy ([#59](https://github.com/agentnameservice/ans-sdk-go/issues/59)) ([7d1fc17](https://github.com/agentnameservice/ans-sdk-go/commit/7d1fc1775bcab41fb45a7a1f3ce34b7bf7af9fb9))


### Miscellaneous

* **deps:** bump actions/checkout from 6.0.3 to 7.0.0 ([#44](https://github.com/agentnameservice/ans-sdk-go/issues/44)) ([8958f55](https://github.com/agentnameservice/ans-sdk-go/commit/8958f55d3e2b468d9579c9ec0c3ee4233d632dfd))
* **deps:** bump actions/checkout from 7.0.0 to 7.0.1 ([#61](https://github.com/agentnameservice/ans-sdk-go/issues/61)) ([fd1cf3a](https://github.com/agentnameservice/ans-sdk-go/commit/fd1cf3a275d665200982e3e781a3487e5216d951))
* **deps:** bump actions/setup-go from 6.4.0 to 7.0.0 ([#62](https://github.com/agentnameservice/ans-sdk-go/issues/62)) ([302fc94](https://github.com/agentnameservice/ans-sdk-go/commit/302fc945c4c35cfb85743bc2157bbbdb154e0dff))
* **deps:** bump github.com/fxamacker/cbor/v2 from 2.9.2 to 2.9.3 ([#70](https://github.com/agentnameservice/ans-sdk-go/issues/70)) ([dc6c2d5](https://github.com/agentnameservice/ans-sdk-go/commit/dc6c2d5ec8e22488aaa6a64e10a9f3961f8ed171))
* **deps:** bump github.com/miekg/dns from 1.1.72 to 1.1.73 ([#69](https://github.com/agentnameservice/ans-sdk-go/issues/69)) ([1b9782a](https://github.com/agentnameservice/ans-sdk-go/commit/1b9782a57ce8a6a631cde643713b2b95a1c84215))
* **deps:** bump golang.org/x/net from 0.51.0 to 0.55.0 ([#51](https://github.com/agentnameservice/ans-sdk-go/issues/51)) ([e57f69d](https://github.com/agentnameservice/ans-sdk-go/commit/e57f69ddf0dc50ed504664aa45d31ab16e167318))
* **deps:** bump golangci/golangci-lint-action from 9.2.1 to 9.3.0 ([#48](https://github.com/agentnameservice/ans-sdk-go/issues/48)) ([521d750](https://github.com/agentnameservice/ans-sdk-go/commit/521d75095ff2f71d515b15e90c988c86e7534525))
* **deps:** bump goreleaser/goreleaser-action from 7.2.2 to 7.2.3 ([#49](https://github.com/agentnameservice/ans-sdk-go/issues/49)) ([d720054](https://github.com/agentnameservice/ans-sdk-go/commit/d7200546ed850652814db9725178207a2f5181aa))

## [0.1.17](https://github.com/agentnameservice/ans-sdk-go/compare/v0.1.16...v0.1.17) (2026-06-23)


### Miscellaneous

* update repository references from godaddy to agentnameservice ([#45](https://github.com/agentnameservice/ans-sdk-go/issues/45)) ([9d67e53](https://github.com/agentnameservice/ans-sdk-go/commit/9d67e539b6331ec16a3b89fad038d710bf8f8ecb))

## [0.1.16](https://github.com/godaddy/ans-sdk-go/compare/v0.1.15...v0.1.16) (2026-06-03)


### Miscellaneous

* **deps:** bump actions/checkout from 6.0.2 to 6.0.3 ([#41](https://github.com/godaddy/ans-sdk-go/issues/41)) ([95ddeb0](https://github.com/godaddy/ans-sdk-go/commit/95ddeb0477b4f6df4fc39ff0c21176b92a45ae8f))
* **deps:** bump golangci/golangci-lint-action from 9.2.0 to 9.2.1 ([#40](https://github.com/godaddy/ans-sdk-go/issues/40)) ([ca7b90e](https://github.com/godaddy/ans-sdk-go/commit/ca7b90efd38cd314c41647ade75813f0760b1a3c))
* **deps:** bump goreleaser/goreleaser-action from 7.2.1 to 7.2.2 ([#38](https://github.com/godaddy/ans-sdk-go/issues/38)) ([5394dae](https://github.com/godaddy/ans-sdk-go/commit/5394dae080dc172b95833d0277ee2c65bbcdc814))

## [0.1.15](https://github.com/godaddy/ans-sdk-go/compare/v0.1.14...v0.1.15) (2026-05-14)


### Features

* **dns:** fix incorrect records handling with detailed structure ([#33](https://github.com/godaddy/ans-sdk-go/issues/33)) ([efee1fb](https://github.com/godaddy/ans-sdk-go/commit/efee1fb1a95f64eb258ee3983c7c749ca043a17e))

## [0.1.14](https://github.com/godaddy/ans-sdk-go/compare/v0.1.13...v0.1.14) (2026-05-12)


### Features

* **search:** implement functional options for SearchAgents with lifecycle status and protocol filters ([#31](https://github.com/godaddy/ans-sdk-go/issues/31)) ([55a28cd](https://github.com/godaddy/ans-sdk-go/commit/55a28cda16869f15b4625c5fe9e66e0eee7abb99))

## [0.1.13](https://github.com/godaddy/ans-sdk-go/compare/v0.1.12...v0.1.13) (2026-05-07)


### Features

* **installation:** add Homebrew and Scoop installation options for a… ([#29](https://github.com/godaddy/ans-sdk-go/issues/29)) ([70f10e8](https://github.com/godaddy/ans-sdk-go/commit/70f10e85ca9b149c5b385a4acc2a4621c9ae939d))

## [0.1.12](https://github.com/godaddy/ans-sdk-go/compare/v0.1.11...v0.1.12) (2026-05-06)


### Miscellaneous

* **deps:** bump github.com/fxamacker/cbor/v2 from 2.9.1 to 2.9.2 ([#24](https://github.com/godaddy/ans-sdk-go/issues/24)) ([5cfcbbb](https://github.com/godaddy/ans-sdk-go/commit/5cfcbbb6d5e3766149f367178efebea624a051b0))

## [0.1.11](https://github.com/godaddy/ans-sdk-go/compare/v0.1.10...v0.1.11) (2026-05-06)


### Miscellaneous

* **deps:** bump googleapis/release-please-action from 4.4.1 to 5.0.0 ([#19](https://github.com/godaddy/ans-sdk-go/issues/19)) ([9feaed9](https://github.com/godaddy/ans-sdk-go/commit/9feaed9a8c5331f60d7ccef64517f9ec9795bb56))

## [0.1.10](https://github.com/godaddy/ans-sdk-go/compare/v0.1.9...v0.1.10) (2026-05-06)


### Bug Fixes

* **verify-dns:** surface missingRecords/incorrectRecords on 422 ([#25](https://github.com/godaddy/ans-sdk-go/issues/25)) ([d4f2a30](https://github.com/godaddy/ans-sdk-go/commit/d4f2a30462a177949d288d9c2c5e13963fe00f46)), closes [#14](https://github.com/godaddy/ans-sdk-go/issues/14)

## [0.1.9](https://github.com/godaddy/ans-sdk-go/compare/v0.1.8...v0.1.9) (2026-05-02)


### Features

* **release:** combine release PR and GoReleaser for streamlined binary uploads ([#22](https://github.com/godaddy/ans-sdk-go/issues/22)) ([7883edd](https://github.com/godaddy/ans-sdk-go/commit/7883edd33aa88002365ffb12d9a2b62bd35d24d5))

## [0.1.8](https://github.com/godaddy/ans-sdk-go/compare/v0.1.7...v0.1.8) (2026-05-01)


### Features

* **goreleaser:** add GoReleaser configuration for ans-cli binary builds ([#20](https://github.com/godaddy/ans-sdk-go/issues/20)) ([6bb6589](https://github.com/godaddy/ans-sdk-go/commit/6bb6589669e25489dac52d1d445cd5fac8b8df7e))

## [0.1.7](https://github.com/godaddy/ans-sdk-go/compare/v0.1.6...v0.1.7) (2026-04-21)


### Features

* **scitt:** add SCITT verification support ([#17](https://github.com/godaddy/ans-sdk-go/issues/17)) ([6113b0c](https://github.com/godaddy/ans-sdk-go/commit/6113b0cce5f529337cc10d275b9c39d61a872864))


### Miscellaneous

* **deps:** bump actions/upload-artifact from 7.0.0 to 7.0.1 ([#15](https://github.com/godaddy/ans-sdk-go/issues/15)) ([1725641](https://github.com/godaddy/ans-sdk-go/commit/17256413318397ca075a5d66f38f10b724a0b241))
* **deps:** bump googleapis/release-please-action from 4.4.0 to 4.4.1 ([#16](https://github.com/godaddy/ans-sdk-go/issues/16)) ([45f68e0](https://github.com/godaddy/ans-sdk-go/commit/45f68e058f944bc7846d9b5ea2f19aa2ed6cbba9))

## [0.1.6](https://github.com/godaddy/ans-sdk-go/compare/v0.1.5...v0.1.6) (2026-03-30)


### Miscellaneous

* **deps:** bump actions/setup-go from 6.3.0 to 6.4.0 ([#12](https://github.com/godaddy/ans-sdk-go/issues/12)) ([0b2c2c0](https://github.com/godaddy/ans-sdk-go/commit/0b2c2c0cded43a7517843c28c9bcb33c0398814f))

## [0.1.5](https://github.com/godaddy/ans-sdk-go/compare/v0.1.4...v0.1.5) (2026-03-10)


### Documentation

* update README with API key usage and add agent functions ([#10](https://github.com/godaddy/ans-sdk-go/issues/10)) ([1de82f4](https://github.com/godaddy/ans-sdk-go/commit/1de82f4c537e40179f4b5c4dc85ebe78bd0c7144))

## [0.1.4](https://github.com/godaddy/ans-sdk-go/compare/v0.1.3...v0.1.4) (2026-03-04)


### Miscellaneous

* **deps:** bump actions/checkout from 4.3.1 to 6.0.2 ([#8](https://github.com/godaddy/ans-sdk-go/issues/8)) ([8a66ea7](https://github.com/godaddy/ans-sdk-go/commit/8a66ea77c451e3cfdfe54c49bb6e35c9824cc919))
* **deps:** bump actions/upload-artifact from 6.0.0 to 7.0.0 ([#7](https://github.com/godaddy/ans-sdk-go/issues/7)) ([4fcbf6f](https://github.com/godaddy/ans-sdk-go/commit/4fcbf6fa43bc8dbfac37a50f428c877d273060b4))

## [0.1.3](https://github.com/godaddy/ans-sdk-go/compare/v0.1.2...v0.1.3) (2026-03-04)


### Bug Fixes

* run "go fix" for "any, slices.Contains...etc" ([fdab423](https://github.com/godaddy/ans-sdk-go/commit/fdab423f7e08f779bd7226b545fd6a2701e84d02))
* update deps ([#5](https://github.com/godaddy/ans-sdk-go/issues/5)) ([fdab423](https://github.com/godaddy/ans-sdk-go/commit/fdab423f7e08f779bd7226b545fd6a2701e84d02))


### Miscellaneous

* add dependabot.yml ([fdab423](https://github.com/godaddy/ans-sdk-go/commit/fdab423f7e08f779bd7226b545fd6a2701e84d02))

## [0.1.2](https://github.com/godaddy/ans-sdk-go/compare/v0.1.1...v0.1.2) (2026-03-04)


### Bug Fixes

* only lint on pr ([#3](https://github.com/godaddy/ans-sdk-go/issues/3)) ([4ba400b](https://github.com/godaddy/ans-sdk-go/commit/4ba400b3b3f4b4599211c5313ce8dd325adc96a0))

## [0.1.1](https://github.com/godaddy/ans-sdk-go/compare/v0.1.0...v0.1.1) (2026-03-03)


### Miscellaneous

* add release.yml and associated files for release please. ([#1](https://github.com/godaddy/ans-sdk-go/issues/1)) ([bff540d](https://github.com/godaddy/ans-sdk-go/commit/bff540d0666983d0b9fc5241eec355df2a589ca0))

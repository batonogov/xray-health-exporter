# Changelog

## [1.9.2](https://github.com/batonogov/xray-health-exporter/compare/v1.9.1...v1.9.2) (2026-12-24)


### Bug Fixes

* **docker:** upgrade base packages in the runtime image ([#213](https://github.com/batonogov/xray-health-exporter/issues/213)) ([4b039fd](https://github.com/batonogov/xray-health-exporter/commit/4b039fd22e6c4104b1cb3e74412e0a72d2a5c263))

## [1.9.1](https://github.com/batonogov/xray-health-exporter/compare/v1.9.0...v1.9.1) (2026-12-24)


### Dependencies

* **deps:** bump alpine ([#209](https://github.com/batonogov/xray-health-exporter/issues/209)) ([3d42e43](https://github.com/batonogov/xray-health-exporter/commit/3d42e438cbff4044e2b5ec0905dea50c7d209bce))
* **deps:** bump the github-actions group with 3 updates ([#211](https://github.com/batonogov/xray-health-exporter/issues/211)) ([6688ab5](https://github.com/batonogov/xray-health-exporter/commit/6688ab50ccd348f5096419ea283922a1af42e85d))
* **deps:** bump the go-dependencies group with 2 updates ([#210](https://github.com/batonogov/xray-health-exporter/issues/210)) ([daf8f62](https://github.com/batonogov/xray-health-exporter/commit/daf8f621c7729f50074e9a2bae5d3e62a1f71e72))

## [1.9.0](https://github.com/batonogov/xray-health-exporter/compare/v1.8.5...v1.9.0) (2026-12-13)


### Features

* accept Remnawave share links ([#202](https://github.com/batonogov/xray-health-exporter/issues/202)) ([5e7e8a3](https://github.com/batonogov/xray-health-exporter/commit/5e7e8a357e89974c338567f1d738b94bbacaf434))
* add --version and --check-config, log state transitions ([#207](https://github.com/batonogov/xray-health-exporter/issues/207)) ([e53bb57](https://github.com/batonogov/xray-health-exporter/commit/e53bb571ea7e539fffc77b8a7a0e2d51ae3bd364))
* isolate broken subscription entries ([#206](https://github.com/batonogov/xray-health-exporter/issues/206)) ([81326b9](https://github.com/batonogov/xray-health-exporter/commit/81326b9bc25dbf1b31af769ee136c6a31d20cab9))
* support modern Xray share links ([#200](https://github.com/batonogov/xray-health-exporter/issues/200)) ([d6f26d5](https://github.com/batonogov/xray-health-exporter/commit/d6f26d5146ec64c274bfc1ad7a7c0950fffb8953))


### Bug Fixes

* count every failed check and exit non-zero when probing stops ([#204](https://github.com/batonogov/xray-health-exporter/issues/204)) ([af0461b](https://github.com/batonogov/xray-health-exporter/commit/af0461bb6b4ca1139fdaf2d626d770da9a6741b7))
* **deps:** update Go modules with known vulnerabilities ([#197](https://github.com/batonogov/xray-health-exporter/issues/197)) ([b91818e](https://github.com/batonogov/xray-health-exporter/commit/b91818e54f60fba49405d07ac2b011fa11acf480))
* harden runtime handling and add CI quality gates ([#199](https://github.com/batonogov/xray-health-exporter/issues/199)) ([4470b3e](https://github.com/batonogov/xray-health-exporter/commit/4470b3ef7f079b4e7882fe241789f7b3fc67c448))
* keep credentials and core logs out of stdout and errors ([#205](https://github.com/batonogov/xray-health-exporter/issues/205)) ([2174d67](https://github.com/batonogov/xray-health-exporter/commit/2174d67a19e7418d6749f947b76fe5287031f1ce))

## [1.8.5](https://github.com/batonogov/xray-health-exporter/compare/v1.8.4...v1.8.5) (2026-12-11)


### Dependencies

* **deps:** bump alpine ([#194](https://github.com/batonogov/xray-health-exporter/issues/194)) ([0d042a9](https://github.com/batonogov/xray-health-exporter/commit/0d042a986981692bd43c8d42c7f4c712dfa5f2a5))
* **deps:** bump softprops/action-gh-release ([#195](https://github.com/batonogov/xray-health-exporter/issues/195)) ([54011b0](https://github.com/batonogov/xray-health-exporter/commit/54011b081463fad2ce482490ba2cfb51e01c5415))

## [1.8.4](https://github.com/batonogov/xray-health-exporter/compare/v1.8.3...v1.8.4) (2026-12-07)


### Dependencies

* **deps:** bump actions/setup-go ([#190](https://github.com/batonogov/xray-health-exporter/issues/190)) ([3a064bc](https://github.com/batonogov/xray-health-exporter/commit/3a064bc148870d602ba1de42bbeb42a2670704c7))
* **deps:** bump golang ([#189](https://github.com/batonogov/xray-health-exporter/issues/189)) ([79c8eb3](https://github.com/batonogov/xray-health-exporter/commit/79c8eb34191ff80190c7b2f924a8e67bb50853f0))
* **deps:** bump the go-dependencies group with 2 updates ([#191](https://github.com/batonogov/xray-health-exporter/issues/191)) ([73c446f](https://github.com/batonogov/xray-health-exporter/commit/73c446f684a2b152ce8fd833b49783aee67a1de5))
* **deps:** bump xray-core to v26.11.9 ([#193](https://github.com/batonogov/xray-health-exporter/issues/193)) ([19f9fc7](https://github.com/batonogov/xray-health-exporter/commit/19f9fc7fed287ae44ca95289461c368556c86a13))

## [1.8.3](https://github.com/batonogov/xray-health-exporter/compare/v1.8.2...v1.8.3) (2026-11-20)


### Dependencies

* **deps:** bump alpine ([#186](https://github.com/batonogov/xray-health-exporter/issues/186)) ([e3b2caf](https://github.com/batonogov/xray-health-exporter/commit/e3b2cafa266ad7bff818a1b2de32b7bc3f3c7c88))
* **deps:** bump github.com/prometheus/common ([#185](https://github.com/batonogov/xray-health-exporter/issues/185)) ([e80b776](https://github.com/batonogov/xray-health-exporter/commit/e80b776d5a66e94f6a6530eddc6c854b4943d130))
* **deps:** bump the github-actions group with 2 updates ([#187](https://github.com/batonogov/xray-health-exporter/issues/187)) ([ea1305e](https://github.com/batonogov/xray-health-exporter/commit/ea1305e5b8f0350382655b8a34a89231758d8399))

## [1.8.2](https://github.com/batonogov/xray-health-exporter/compare/v1.8.1...v1.8.2) (2026-11-03)


### Dependencies

* **deps:** bump golang ([#182](https://github.com/batonogov/xray-health-exporter/issues/182)) ([decfa45](https://github.com/batonogov/xray-health-exporter/commit/decfa45d5a51f596242ad2adaaf0d55589510581))
* **deps:** bump the go-dependencies group with 3 updates ([#183](https://github.com/batonogov/xray-health-exporter/issues/183)) ([c67b14f](https://github.com/batonogov/xray-health-exporter/commit/c67b14f284c308643a8896186e163b081cba1be9))

## [1.8.1](https://github.com/batonogov/xray-health-exporter/compare/v1.8.0...v1.8.1) (2026-10-29)


### Dependencies

* **deps:** bump alpine ([#179](https://github.com/batonogov/xray-health-exporter/issues/179)) ([223d13a](https://github.com/batonogov/xray-health-exporter/commit/223d13a0fac980daa0a1b77be818e0172fa30813))
* **deps:** bump docker/login-action ([#180](https://github.com/batonogov/xray-health-exporter/issues/180)) ([1354555](https://github.com/batonogov/xray-health-exporter/commit/1354555ee860cd0b10aff50af6d419ddb479f6ae))

## [1.8.0](https://github.com/batonogov/xray-health-exporter/compare/v1.7.6...v1.8.0) (2026-10-26)


### Features

* expand subscription support and upgrade Go/Xray-core ([#171](https://github.com/batonogov/xray-health-exporter/issues/171)) ([14bd1b1](https://github.com/batonogov/xray-health-exporter/commit/14bd1b1863735347418ad685328122b2ec94352b))


### Bug Fixes

* reject unsafe probe intervals and timeouts ([#174](https://github.com/batonogov/xray-health-exporter/issues/174)) ([c8ba2c3](https://github.com/batonogov/xray-health-exporter/commit/c8ba2c3920a54a04f3e1cdd00bcbc27db9df1735))

## [1.7.6](https://github.com/batonogov/xray-health-exporter/compare/v1.7.5...v1.7.6) (2026-10-14)


### Dependencies

* **deps:** bump github.com/prometheus/common ([#166](https://github.com/batonogov/xray-health-exporter/issues/166)) ([dbe6542](https://github.com/batonogov/xray-health-exporter/commit/dbe65426e9eaa7b150f545547b07dfb442435404))
* **deps:** bump golang ([#168](https://github.com/batonogov/xray-health-exporter/issues/168)) ([12f0981](https://github.com/batonogov/xray-health-exporter/commit/12f098174d97204ebbb8489569c4d2f061cf709f))
* **deps:** bump the github-actions group with 2 updates ([#170](https://github.com/batonogov/xray-health-exporter/issues/170)) ([a1b7246](https://github.com/batonogov/xray-health-exporter/commit/a1b72468a124f8b05576850cf802192c16270978))
* **deps:** bump the go-dependencies group with 2 updates ([#169](https://github.com/batonogov/xray-health-exporter/issues/169)) ([d510d9e](https://github.com/batonogov/xray-health-exporter/commit/d510d9ea7ec5053b9baeeb9b1bf38f8c78b22946))

## [1.7.5](https://github.com/batonogov/xray-health-exporter/compare/v1.7.4...v1.7.5) (2026-09-30)


### Dependencies

* **deps:** bump alpine in the docker-dependencies group ([#162](https://github.com/batonogov/xray-health-exporter/issues/162)) ([5f3e68d](https://github.com/batonogov/xray-health-exporter/commit/5f3e68ddb6ce356dfdd6a75d22e6edd07b49fc2e))
* **deps:** bump the github-actions group with 3 updates ([#163](https://github.com/batonogov/xray-health-exporter/issues/163)) ([a5734be](https://github.com/batonogov/xray-health-exporter/commit/a5734beb5a3ca2c4afa0368e1d3c673128d0fa4a))
* **deps:** bump the go-dependencies group with 2 updates ([#165](https://github.com/batonogov/xray-health-exporter/issues/165)) ([17e2f18](https://github.com/batonogov/xray-health-exporter/commit/17e2f18e8f8dffe5a756be69831bbb80a465fbbd))

## [1.7.4](https://github.com/batonogov/xray-health-exporter/compare/v1.7.3...v1.7.4) (2026-09-20)


### Dependencies

* **deps:** bump docker/setup-qemu-action in the github-actions group ([#160](https://github.com/batonogov/xray-health-exporter/issues/160)) ([b885c46](https://github.com/batonogov/xray-health-exporter/commit/b885c46d37583e39cfb60778f6b6db13f253d565))
* **deps:** bump golang in the docker-dependencies group ([#158](https://github.com/batonogov/xray-health-exporter/issues/158)) ([1b60912](https://github.com/batonogov/xray-health-exporter/commit/1b60912e4a9c5a9cca4bd0118bc4b78ab7bbc906))
* **deps:** bump the go-dependencies group with 2 updates ([#159](https://github.com/batonogov/xray-health-exporter/issues/159)) ([69dc4b2](https://github.com/batonogov/xray-health-exporter/commit/69dc4b251ce2ee038e75edd52683c0dd11a0a4ce))

## [1.7.3](https://github.com/batonogov/xray-health-exporter/compare/v1.7.2...v1.7.3) (2026-09-01)


### Dependencies

* **deps:** bump softprops/action-gh-release ([#156](https://github.com/batonogov/xray-health-exporter/issues/156)) ([fe40e11](https://github.com/batonogov/xray-health-exporter/commit/fe40e1112f121e06001fc8bd0fad123d993de058))
* **deps:** bump the go-dependencies group with 2 updates ([#155](https://github.com/batonogov/xray-health-exporter/issues/155)) ([a56ba47](https://github.com/batonogov/xray-health-exporter/commit/a56ba474eb3986e24bbb740ec5d62069d1e72932))

## [1.7.2](https://github.com/batonogov/xray-health-exporter/compare/v1.7.1...v1.7.2) (2026-08-25)


### Dependencies

* **deps:** bump docker/setup-buildx-action in the github-actions group ([#153](https://github.com/batonogov/xray-health-exporter/issues/153)) ([0bd531c](https://github.com/batonogov/xray-health-exporter/commit/0bd531cb5b8966c92894b01c8886dcf26cbb9745))
* **deps:** bump golang in the docker-dependencies group ([#151](https://github.com/batonogov/xray-health-exporter/issues/151)) ([a6dd5f2](https://github.com/batonogov/xray-health-exporter/commit/a6dd5f2864163d4b96b4821cd94a22b17331f1bf))
* **deps:** bump the go-dependencies group with 2 updates ([#152](https://github.com/batonogov/xray-health-exporter/issues/152)) ([f4f5286](https://github.com/batonogov/xray-health-exporter/commit/f4f5286d73ba7278ab6aaa0d2d28a3c451719edc))

## [1.7.1](https://github.com/batonogov/xray-health-exporter/compare/v1.7.0...v1.7.1) (2026-08-18)


### Dependencies

* **deps:** bump docker/login-action in the github-actions group ([#148](https://github.com/batonogov/xray-health-exporter/issues/148)) ([909103b](https://github.com/batonogov/xray-health-exporter/commit/909103bc8252de4d698ccee54dc3849a3fc72c2b))
* **deps:** bump golang in the docker-dependencies group ([#150](https://github.com/batonogov/xray-health-exporter/issues/150)) ([5e59c6d](https://github.com/batonogov/xray-health-exporter/commit/5e59c6d06343df0f4da8cae7c63ce0a09455729b))

## [1.7.0](https://github.com/batonogov/xray-health-exporter/compare/v1.6.4...v1.7.0) (2026-07-29)


### Features

* support modern VLESS share links ([#144](https://github.com/batonogov/xray-health-exporter/issues/144)) ([e986e6a](https://github.com/batonogov/xray-health-exporter/commit/e986e6aa7c40a2e4e948d63f559950cecc023b11))


### Bug Fixes

* **deps:** update gRPC to 1.82.1 ([#146](https://github.com/batonogov/xray-health-exporter/issues/146)) ([297aec8](https://github.com/batonogov/xray-health-exporter/commit/297aec86a66d9a338b44cb234d312189a4d10474))

## [1.6.4](https://github.com/batonogov/xray-health-exporter/compare/v1.6.3...v1.6.4) (2026-07-28)


### Dependencies

* **deps:** bump docker/login-action in the github-actions group ([#143](https://github.com/batonogov/xray-health-exporter/issues/143)) ([7fa8b5f](https://github.com/batonogov/xray-health-exporter/commit/7fa8b5fce2049736a0e8f072a498b70c6fd17a20))
* **deps:** bump github.com/prometheus/client_golang ([#139](https://github.com/batonogov/xray-health-exporter/issues/139)) ([1450cc4](https://github.com/batonogov/xray-health-exporter/commit/1450cc44f1be6a3723fc0199d8520c2c6befe89c))
* **deps:** bump the github-actions group with 2 updates ([#140](https://github.com/batonogov/xray-health-exporter/issues/140)) ([8b71098](https://github.com/batonogov/xray-health-exporter/commit/8b710988856f65485b11c006cb1e284942062c9d))
* **deps:** bump the go-dependencies group with 4 updates ([#142](https://github.com/batonogov/xray-health-exporter/issues/142)) ([6101665](https://github.com/batonogov/xray-health-exporter/commit/61016650e9dbfd5ad2423912620ecca116039540))

## [1.6.3](https://github.com/batonogov/xray-health-exporter/compare/v1.6.2...v1.6.3) (2026-07-16)


### Bug Fixes

* **ci:** correct truncated setup-go SHA (38→40 chars) ([#133](https://github.com/batonogov/xray-health-exporter/issues/133)) ([5b197e4](https://github.com/batonogov/xray-health-exporter/commit/5b197e48f760e6b57e5039c55bfa579c7aaeec90))


### Dependencies

* **deps:** bump github.com/prometheus/common ([#137](https://github.com/batonogov/xray-health-exporter/issues/137)) ([98edffd](https://github.com/batonogov/xray-health-exporter/commit/98edffdacdda0c16fec2e53df5607d0ae507ca97))
* **deps:** bump golang in the docker-dependencies group ([#136](https://github.com/batonogov/xray-health-exporter/issues/136)) ([5b65e81](https://github.com/batonogov/xray-health-exporter/commit/5b65e81af7eacf27421c304c58398265f5b97140))
* **deps:** bump softprops/action-gh-release ([#138](https://github.com/batonogov/xray-health-exporter/issues/138)) ([ee1a481](https://github.com/batonogov/xray-health-exporter/commit/ee1a4815906b026e74f2b938dd67639a15af027b))
* **deps:** bump the github-actions group with 2 updates ([#135](https://github.com/batonogov/xray-health-exporter/issues/135)) ([74ba055](https://github.com/batonogov/xray-health-exporter/commit/74ba055269dabea3ffb19f6e5af585c7f1846160))

## [1.6.2](https://github.com/batonogov/xray-health-exporter/compare/v1.6.1...v1.6.2) (2026-06-25)


### Dependencies

* **deps:** bump actions/checkout in the github-actions group ([#130](https://github.com/batonogov/xray-health-exporter/issues/130)) ([a492136](https://github.com/batonogov/xray-health-exporter/commit/a4921366399cb186644aa4fcee8ea2bd27859b45))
* **deps:** bump github.com/prometheus/common ([#129](https://github.com/batonogov/xray-health-exporter/issues/129)) ([e896a04](https://github.com/batonogov/xray-health-exporter/commit/e896a0458c2d44c71b39414192c7c73f40e117e3))

## [1.6.1](https://github.com/batonogov/xray-health-exporter/compare/v1.6.0...v1.6.1) (2026-06-16)


### Dependencies

* **deps:** bump alpine in the docker-dependencies group ([#126](https://github.com/batonogov/xray-health-exporter/issues/126)) ([2c7b61a](https://github.com/batonogov/xray-health-exporter/commit/2c7b61a813269bf3386686872fba4951c6cc5557))
* **deps:** bump the go-dependencies group with 3 updates ([#127](https://github.com/batonogov/xray-health-exporter/issues/127)) ([d80a53a](https://github.com/batonogov/xray-health-exporter/commit/d80a53a4ed103daf299cf6068e2a3c040847b06c))

## [1.6.0](https://github.com/batonogov/xray-health-exporter/compare/v1.5.0...v1.6.0) (2026-06-16)


### Features

* add benchmark tests ([#108](https://github.com/batonogov/xray-health-exporter/issues/108)) ([6deac49](https://github.com/batonogov/xray-health-exporter/commit/6deac495affba537c3d4d2aca5394bd208641866)), closes [#39](https://github.com/batonogov/xray-health-exporter/issues/39)
* **checker:** add ip and download check methods ([#114](https://github.com/batonogov/xray-health-exporter/issues/114)) ([#123](https://github.com/batonogov/xray-health-exporter/issues/123)) ([40b5c1a](https://github.com/batonogov/xray-health-exporter/commit/40b5c1ab316bb544ff8aee872ce3e22b0304a47e))
* **checker:** measure tunnel latency as TTFB via httptrace ([#120](https://github.com/batonogov/xray-health-exporter/issues/120)) ([6e51e38](https://github.com/batonogov/xray-health-exporter/commit/6e51e38b2c13515ea8b615882df6abe1fdf3f7ab))
* **metrics:** push metrics to Prometheus Pushgateway ([#121](https://github.com/batonogov/xray-health-exporter/issues/121)) ([88d0b62](https://github.com/batonogov/xray-health-exporter/commit/88d0b62117c00cba67c3b5c941b14ee9b2bc75fb))
* **server:** add optional Basic Auth for /metrics endpoint ([#119](https://github.com/batonogov/xray-health-exporter/issues/119)) ([6e4f80c](https://github.com/batonogov/xray-health-exporter/commit/6e4f80c792113e5e7d6c6c60f6ef92fce413c53f))
* **server:** add RUN_ONCE mode for one-shot check cycle ([#122](https://github.com/batonogov/xray-health-exporter/issues/122)) ([5012c08](https://github.com/batonogov/xray-health-exporter/commit/5012c08c14c0f8ee87843ae158fa547df16782ea))


### Bug Fixes

* eliminate race condition in mock SOCKS server tests ([#113](https://github.com/batonogov/xray-health-exporter/issues/113)) ([f08e324](https://github.com/batonogov/xray-health-exporter/commit/f08e3240e9b5499b7c256ab95088bd5772eca926)), closes [#112](https://github.com/batonogov/xray-health-exporter/issues/112)


### Refactoring

* split main.go into packages ([#111](https://github.com/batonogov/xray-health-exporter/issues/111)) ([277e3cf](https://github.com/batonogov/xray-health-exporter/commit/277e3cf095ebdba4fa6a01b08c713a0984df7740))

## [1.5.0](https://github.com/batonogov/xray-health-exporter/compare/v1.4.0...v1.5.0) (2026-06-06)


### Features

* add DI interfaces (HealthChecker, MetricsUpdater) on top of current main ([#98](https://github.com/batonogov/xray-health-exporter/issues/98)) ([11337fd](https://github.com/batonogov/xray-health-exporter/commit/11337fdfcf373f7a2038c51b52c4de30c4da0241))
* add exporter internal metrics (build_info, uptime, reload counters) ([#104](https://github.com/batonogov/xray-health-exporter/issues/104)) ([384c46e](https://github.com/batonogov/xray-health-exporter/commit/384c46e4b9121b5d9e5b6e4416acab622a4a5224))
* add Grafana dashboard for tunnel monitoring ([#97](https://github.com/batonogov/xray-health-exporter/issues/97)) ([c985c04](https://github.com/batonogov/xray-health-exporter/commit/c985c049bfb17807db76da297b3e79c2f9f888ff))
* add histogram metric for latency percentile queries ([#102](https://github.com/batonogov/xray-health-exporter/issues/102)) ([54fcea3](https://github.com/batonogov/xray-health-exporter/commit/54fcea338a0328a7374010b4dd2002b6b990b545)), closes [#29](https://github.com/batonogov/xray-health-exporter/issues/29)
* add xray_tunnel_error_total metric with error categorization ([#100](https://github.com/batonogov/xray-health-exporter/issues/100)) ([03cb6a0](https://github.com/batonogov/xray-health-exporter/commit/03cb6a05fda51253e61b29d94cd6bdc7d30bfc77))
* exponential backoff for repeated tunnel check failures ([#103](https://github.com/batonogov/xray-health-exporter/issues/103)) ([609c693](https://github.com/batonogov/xray-health-exporter/commit/609c69327fcd3ec5f3e3b407ca6694726eb01b1e))
* support custom SOCKS ports in tunnel configuration ([#99](https://github.com/batonogov/xray-health-exporter/issues/99)) ([aed219e](https://github.com/batonogov/xray-health-exporter/commit/aed219efb42fff6e72bb5d593a7846e31fb6fb9e))


### Bug Fixes

* resolve rebase conflicts and address review feedback ([#101](https://github.com/batonogov/xray-health-exporter/issues/101)) ([454af73](https://github.com/batonogov/xray-health-exporter/commit/454af73c13eb7e515c472e65f880de54402a2478))
* stabilize TestMetricsEndpoint_IncludesHistogram flaky test ([18a4eeb](https://github.com/batonogov/xray-health-exporter/commit/18a4eeb391072c19bae5c0451eee685a01c24ee9))


### Dependencies

* **deps:** bump golang in the docker-dependencies group ([#107](https://github.com/batonogov/xray-health-exporter/issues/107)) ([4c7c423](https://github.com/batonogov/xray-health-exporter/commit/4c7c423f8c39d318ed1ca04894839131907f8a6b))

## [1.4.0](https://github.com/batonogov/xray-health-exporter/compare/v1.3.0...v1.4.0) (2026-05-26)


### Features

* staggered initial checks to prevent thundering herd ([#95](https://github.com/batonogov/xray-health-exporter/issues/95)) ([de20435](https://github.com/batonogov/xray-health-exporter/commit/de20435e1f5e8e4c718ff651de67340df964650a))


### Bug Fixes

* gRPC+Reality connection reset by setting authority fallback ([#93](https://github.com/batonogov/xray-health-exporter/issues/93)) ([0d60660](https://github.com/batonogov/xray-health-exporter/commit/0d606607ed2112a9b2a69736c7e3e96eca97ce08))

## [1.3.0](https://github.com/batonogov/xray-health-exporter/compare/v1.2.3...v1.3.0) (2026-05-26)


### Features

* structured logging (slog) ([#89](https://github.com/batonogov/xray-health-exporter/issues/89)) ([c4a8940](https://github.com/batonogov/xray-health-exporter/commit/c4a8940e87e1f4ebc32078092132bad95ccba2e9))
* support gRPC transport in VLESS URL parsing ([#91](https://github.com/batonogov/xray-health-exporter/issues/91)) ([5b7b06d](https://github.com/batonogov/xray-health-exporter/commit/5b7b06d58b825bbe08ef0edd6cfc4f0352d3556e))


### Dependencies

* **deps:** bump the go-dependencies group with 2 updates ([#86](https://github.com/batonogov/xray-health-exporter/issues/86)) ([0a8bb09](https://github.com/batonogov/xray-health-exporter/commit/0a8bb090a002e2c99669f0c77dc9c59cee3fee91))

## [1.2.3](https://github.com/batonogov/xray-health-exporter/compare/v1.2.2...v1.2.3) (2026-05-13)


### Dependencies

* **deps:** bump docker/setup-qemu-action in the github-actions group ([#83](https://github.com/batonogov/xray-health-exporter/issues/83)) ([732fe24](https://github.com/batonogov/xray-health-exporter/commit/732fe24e8a8b52874328323e767943eebb537264))
* **deps:** bump golang in the docker-dependencies group ([#85](https://github.com/batonogov/xray-health-exporter/issues/85)) ([1bfaf5d](https://github.com/batonogov/xray-health-exporter/commit/1bfaf5de9d12aa387ff799243f0b4db2b4c5d490))

## [1.2.2](https://github.com/batonogov/xray-health-exporter/compare/v1.2.1...v1.2.2) (2026-05-05)


### Bug Fixes

* publish versioned Docker aliases with v prefix ([#81](https://github.com/batonogov/xray-health-exporter/issues/81)) ([fe890ac](https://github.com/batonogov/xray-health-exporter/commit/fe890aca0e20e68ce31f410a17fcaa104da52516))

## [1.2.1](https://github.com/batonogov/xray-health-exporter/compare/v1.2.0...v1.2.1) (2026-05-04)


### Dependencies

* **deps:** bump github.com/fsnotify/fsnotify ([#77](https://github.com/batonogov/xray-health-exporter/issues/77)) ([5d85987](https://github.com/batonogov/xray-health-exporter/commit/5d85987d4039faf45305e8e2cc9d05198f14d7cb))

## [1.2.0](https://github.com/batonogov/xray-health-exporter/compare/v1.1.2...v1.2.0) (2026-05-04)


### Features

* add Kubernetes leader election for HA deployments ([#72](https://github.com/batonogov/xray-health-exporter/issues/72)) ([a9abe80](https://github.com/batonogov/xray-health-exporter/commit/a9abe80744647e2a5a36c6638e18e69ce07fa584))

## [1.1.2](https://github.com/batonogov/xray-health-exporter/compare/v1.1.1...v1.1.2) (2026-04-10)


### Bug Fixes

* use go release-type for release-please to include changelog in release body ([#64](https://github.com/batonogov/xray-health-exporter/issues/64)) ([7e3e535](https://github.com/batonogov/xray-health-exporter/commit/7e3e5352435ce41831c1c6a368177e6626070980))

## [1.1.1](https://github.com/batonogov/xray-health-exporter/compare/v1.1.0...v1.1.1) (2026-04-10)


### Bug Fixes

* use release event trigger instead of tag push for release workflow ([#62](https://github.com/batonogov/xray-health-exporter/issues/62)) ([c63979f](https://github.com/batonogov/xray-health-exporter/commit/c63979f9edff016be8e7c375378e39c1d6ad593d))

## [1.1.0](https://github.com/batonogov/xray-health-exporter/compare/v1.0.1...v1.1.0) (2026-04-10)


### Features

* xray_config_file, all protocols, subscription URL support ([#60](https://github.com/batonogov/xray-health-exporter/issues/60)) ([361e199](https://github.com/batonogov/xray-health-exporter/commit/361e1998082b174f99d85cd7f990f2ff7c4ee858))

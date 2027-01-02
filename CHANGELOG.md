# Changelog

## [1.5.2](https://github.com/Avunu/samba-nix/compare/v1.5.1...v1.5.2) (2027-01-02)


### Bug Fixes

* **authentik:** give the worker a certificate directory that exists ([#41](https://github.com/Avunu/samba-nix/issues/41)) ([e340f44](https://github.com/Avunu/samba-nix/commit/e340f4433585978dd3ca4950dfa24b89b557d54b))

## [1.5.1](https://github.com/Avunu/samba-nix/compare/v1.5.0...v1.5.1) (2026-12-30)


### Bug Fixes

* **deps:** Bump the nix group with 2 updates ([#39](https://github.com/Avunu/samba-nix/issues/39)) ([fae6af4](https://github.com/Avunu/samba-nix/commit/fae6af48d089f08ce77f2b89b525b5a557aa4afc))

## [1.5.0](https://github.com/Avunu/samba-nix/compare/v1.4.0...v1.5.0) (2026-12-28)


### Features

* authentik 2026.11.1, with its base URL set from authentik.hostName ([#35](https://github.com/Avunu/samba-nix/issues/35)) ([dff4e63](https://github.com/Avunu/samba-nix/commit/dff4e63f4936787c4ef13ebf6a884bf50e7dd4ce))

## [1.4.0](https://github.com/Avunu/samba-nix/compare/v1.3.0...v1.4.0) (2026-12-24)


### Features

* a public binary cache at cache.avunu.io/samba-nix ([#26](https://github.com/Avunu/samba-nix/issues/26)) ([e284b60](https://github.com/Avunu/samba-nix/commit/e284b6034a374f187394bd928e986742d965e414))
* declare users' phone extensions and numbers, and verify their email ([#28](https://github.com/Avunu/samba-nix/issues/28)) ([db55813](https://github.com/Avunu/samba-nix/commit/db55813c92223a4fd2eaa59b11c9212a04705694))


### Bug Fixes

* **server:** the setup step works after a reboot ([#27](https://github.com/Avunu/samba-nix/issues/27)) ([7b4b311](https://github.com/Avunu/samba-nix/commit/7b4b31160f71c0fd1aaeb147b983ab23ef1ea21f))

## [1.3.0](https://github.com/Avunu/samba-nix/compare/v1.2.0...v1.3.0) (2026-12-22)


### Features

* sign in with an email address: domain.upnSuffix ([#21](https://github.com/Avunu/samba-nix/issues/21)) ([a5d47d7](https://github.com/Avunu/samba-nix/commit/a5d47d76002849f641cbeee132b1746c8aa7ab55))


### Bug Fixes

* **deps:** Bump devenv from `563b011` to `f3e5d21` in the nix group ([#24](https://github.com/Avunu/samba-nix/issues/24)) ([f516ff3](https://github.com/Avunu/samba-nix/commit/f516ff360e0f0cb3af1a2806ef0ffb2345745022))

## [1.2.0](https://github.com/Avunu/samba-nix/compare/v1.1.0...v1.2.0) (2026-12-21)


### Features

* Kerberos SSH between domain machines, delegation trust, and OIDC access control ([#19](https://github.com/Avunu/samba-nix/issues/19)) ([57edf4a](https://github.com/Avunu/samba-nix/commit/57edf4a365cd5503df49239977cf522444edd96b))


### Bug Fixes

* **deps:** Bump devenv from `228d422` to `563b011` in the nix group ([#17](https://github.com/Avunu/samba-nix/issues/17)) ([8d5abda](https://github.com/Avunu/samba-nix/commit/8d5abda5488f907fcb6252a00b6d160db5b7c1b7))

## [1.1.0](https://github.com/Avunu/nixos-samba-dc/compare/v1.0.0...v1.1.0) (2026-12-18)


### Features

* add opt-in nftables firewall rule and journal audit logging ([#9](https://github.com/Avunu/nixos-samba-dc/issues/9)) ([fc1a1d2](https://github.com/Avunu/nixos-samba-dc/commit/fc1a1d2d1893bc1e706ae97e2d696347053d925b))
* **client:** join clients to the domain with SSSD and smart-card sign-in ([#13](https://github.com/Avunu/nixos-samba-dc/issues/13)) ([7a7a8d2](https://github.com/Avunu/nixos-samba-dc/commit/7a7a8d24efac662f654a7d057d4f1a2a150a89f4))
* declare OpenID Connect applications in nixosModules.authentik ([#14](https://github.com/Avunu/nixos-samba-dc/issues/14)) ([50f80de](https://github.com/Avunu/nixos-samba-dc/commit/50f80dea584263124fcc505a7ed47c03b34fb0a9))
* smart-card sign-in with PKINIT, authentik and a Kerberos client ([#11](https://github.com/Avunu/nixos-samba-dc/issues/11)) ([c8c6c0e](https://github.com/Avunu/nixos-samba-dc/commit/c8c6c0e26e712762e0e4e295393924227381a506))

## 1.0.0 (2026-12-16)


### Features

* request ECDSA P-384 leaf keys for the DC certificate ([#3](https://github.com/Avunu/nixos-samba-dc/issues/3)) ([cac12f7](https://github.com/Avunu/nixos-samba-dc/commit/cac12f75c585f6b2d4f5babbf126b123065a778f))


### Bug Fixes

* take fork pull requests out of the workflow dispatch lookups ([#1](https://github.com/Avunu/nixos-samba-dc/issues/1)) ([910ad43](https://github.com/Avunu/nixos-samba-dc/commit/910ad433801658c3e4f52379c63e7b1cc303682e))

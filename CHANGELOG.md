# Changelog

## [2.1.1](https://github.com/evertrust/horizon-issuer/compare/2.1.0...2.1.1) (2026-12-11)


### Bug Fixes

* **deps:** bump Go to 1.27.5 and golang.org/x/net to v0.64.0 ([#92](https://github.com/evertrust/horizon-issuer/issues/92)) ([ef3acad](https://github.com/evertrust/horizon-issuer/commit/ef3acad0b1998486fbbf3d658af843b5f88cb959))

## [2.1.0](https://github.com/evertrust/horizon-issuer/compare/2.0.2...2.1.0) (2026-12-08)


### Features

* **chart:** restrict Secret read access to the namespaces that need it ([#91](https://github.com/evertrust/horizon-issuer/issues/91)) ([6fe32a3](https://github.com/evertrust/horizon-issuer/commit/6fe32a3c82f64b2f6d505fe1fc8a01c0ce850160))


### Bug Fixes

* read Secrets directly instead of caching every Secret ([#88](https://github.com/evertrust/horizon-issuer/issues/88)) ([e257c6c](https://github.com/evertrust/horizon-issuer/commit/e257c6c1bfb998e25a257deca7efe3038849e2b5))

## [2.0.2](https://github.com/evertrust/horizon-issuer/compare/2.0.1...2.0.2) (2026-11-26)


### Bug Fixes

* **deps:** bump golang.org/x/net to v0.62.0 and Go to 1.27.4 (INT-1034) ([ebf2264](https://github.com/evertrust/horizon-issuer/commit/ebf2264aee958520cd6cc1320765bd1d0f0200b8))

## [2.0.1](https://github.com/evertrust/horizon-issuer/compare/2.0.0...2.0.1) (2026-11-19)


### Bug Fixes

* **certificaterequest:** bug horizon issuer blocks certificaterequest ([#82](https://github.com/evertrust/horizon-issuer/issues/82)) ([570e1d8](https://github.com/evertrust/horizon-issuer/commit/570e1d8e409193296bc5538f0a2c476763ba426d))
* **certificates:** implement syncLastCertificateId to manage parent Certificate ID updates ([#81](https://github.com/evertrust/horizon-issuer/issues/81)) ([37e04e9](https://github.com/evertrust/horizon-issuer/commit/37e04e977a9c903ded0e102f288c5252a3a573ab))

## [2.0.0](https://github.com/evertrust/horizon-issuer/compare/1.1.0...2.0.0) (2026-10-15)


### ⚠ BREAKING CHANGES

* allow using existing cert-manager approvers ([#68](https://github.com/evertrust/horizon-issuer/issues/68))

### Features

* allow using existing cert-manager approvers ([#68](https://github.com/evertrust/horizon-issuer/issues/68)) ([1911c81](https://github.com/evertrust/horizon-issuer/commit/1911c813bdb70ef3f84b2a75edaa60aef5a0d5e7))
* **challenge:** add challenge support for Horizon issuer ([#73](https://github.com/evertrust/horizon-issuer/issues/73)) ([27679ec](https://github.com/evertrust/horizon-issuer/commit/27679ecf75509a64196aab268eda98fa04470b0e))


### Bug Fixes

* trivy-to-linear action checkout ([#71](https://github.com/evertrust/horizon-issuer/issues/71)) ([c8dc6b4](https://github.com/evertrust/horizon-issuer/commit/c8dc6b49e171a68ec9a8814cb238213fffe7f024))

## [1.1.0](https://github.com/evertrust/horizon-issuer/compare/1.0.2...1.1.0) (2026-05-05)


### Bug Fixes

* allow templating replicas ([#51](https://github.com/evertrust/horizon-issuer/issues/51)) ([6313a30](https://github.com/evertrust/horizon-issuer/commit/6313a30f545b0edd033acfea929c737e91fa92a4))
* **error:** un usable error log in horizon issuer ([#56](https://github.com/evertrust/horizon-issuer/issues/56)) ([ddb0e64](https://github.com/evertrust/horizon-issuer/commit/ddb0e64f21004f93b4ed48b54823ae51aa531e15))


### Miscellaneous Chores

* request release 1.1.0 ([#58](https://github.com/evertrust/horizon-issuer/issues/58)) ([f394d29](https://github.com/evertrust/horizon-issuer/commit/f394d29bad2206e069ef07dc3427a74d36172af3))

## [1.0.2](https://github.com/evertrust/horizon-issuer/compare/1.0.1...1.0.2) (2026-04-09)


### Miscellaneous Chores

* release 1.0.2 ([e99cf19](https://github.com/evertrust/horizon-issuer/commit/e99cf1980d34db2719852b35c3d410d1798fae0a))

## [1.0.1](https://github.com/evertrust/horizon-issuer/compare/v1.0.0...1.0.1) (2026-02-18)


### Bug Fixes

* **helm:** add imagePullSecrets to templatable values ([#42](https://github.com/evertrust/horizon-issuer/issues/42)) ([1bdcff0](https://github.com/evertrust/horizon-issuer/commit/1bdcff0f1974d913c521f8dc8d145b428900909e))
* trim trailing slashes in horizon instances URLs ([#45](https://github.com/evertrust/horizon-issuer/issues/45)) ([c3fe83e](https://github.com/evertrust/horizon-issuer/commit/c3fe83eb2d737258085f8b3244cb9b87a67c53a4))

## [1.0.0](https://github.com/evertrust/horizon-issuer/compare/v1.0.0-alpha.4...v1.0.0) (2026-02-11)


### Features

* generate chart using helm/v2-alpha ([5b1d400](https://github.com/evertrust/horizon-issuer/commit/5b1d400f3847a23f0e480f6dbcf988be520b0234))
* migrate to kubebuilder v4 ([5b1d400](https://github.com/evertrust/horizon-issuer/commit/5b1d400f3847a23f0e480f6dbcf988be520b0234))
* use the horizon go sdk ([5b1d400](https://github.com/evertrust/horizon-issuer/commit/5b1d400f3847a23f0e480f6dbcf988be520b0234))
* v1 graduation ([#22](https://github.com/evertrust/horizon-issuer/issues/22)) ([5b1d400](https://github.com/evertrust/horizon-issuer/commit/5b1d400f3847a23f0e480f6dbcf988be520b0234))


### Bug Fixes

* **issuer:** fix annotations on ingress and certificates ([#17](https://github.com/evertrust/horizon-issuer/issues/17)) ([f14cbc3](https://github.com/evertrust/horizon-issuer/commit/f14cbc3a06932eab5fa0935c53f640f9767b230a))
* **rbac:** give get,list and watch verbs on ingresses ([47aa1c5](https://github.com/evertrust/horizon-issuer/commit/47aa1c51ce1cef3436aa266897e429b176ac158d))
* **rbac:** give get,list and watch verbs on ingresses ([1c6c1a7](https://github.com/evertrust/horizon-issuer/commit/1c6c1a7658948e7037c402a118b238174a9320f9))
* set failure time upon failure ([#16](https://github.com/evertrust/horizon-issuer/issues/16)) ([303d245](https://github.com/evertrust/horizon-issuer/commit/303d245624ed6e9424020a969a61c889ae1a5b4e))

## [1.0.0-alpha.4](https://github.com/evertrust/horizon-issuer/compare/v1.0.0-alpha.3...v1.0.0-alpha.4) (2026-02-11)


### Bug Fixes

* add creds to the publish workflow ([a104d9d](https://github.com/evertrust/horizon-issuer/commit/a104d9d6115bd016fe07dbb9c4efc1cf24c42016))

## [1.0.0-alpha.3](https://github.com/evertrust/horizon-issuer/compare/v1.0.0-alpha.2...v1.0.0-alpha.3) (2026-02-11)


### Features

* setup ko ([#33](https://github.com/evertrust/horizon-issuer/issues/33)) ([d71b11c](https://github.com/evertrust/horizon-issuer/commit/d71b11ce2e682ec4254da10d03e2054cca4246af))

## [1.0.0-alpha.2](https://github.com/evertrust/horizon-issuer/compare/v1.0.0-alpha.1...v1.0.0-alpha.2) (2026-02-10)


### Features

* migrate to kubebuilder v4 ([b528332](https://github.com/evertrust/horizon-issuer/commit/b52833254ae6ed0361b80ce13606388885297d58))
* use the horizon go sdk ([b2173e4](https://github.com/evertrust/horizon-issuer/commit/b2173e49c97408e20fbcbaaa5a2114cb266d5773))


### Bug Fixes

* **issuer:** fix annotations on ingress and certificates ([#17](https://github.com/evertrust/horizon-issuer/issues/17)) ([f14cbc3](https://github.com/evertrust/horizon-issuer/commit/f14cbc3a06932eab5fa0935c53f640f9767b230a))
* **rbac:** give get,list and watch verbs on ingresses ([47aa1c5](https://github.com/evertrust/horizon-issuer/commit/47aa1c51ce1cef3436aa266897e429b176ac158d))
* **rbac:** give get,list and watch verbs on ingresses ([1c6c1a7](https://github.com/evertrust/horizon-issuer/commit/1c6c1a7658948e7037c402a118b238174a9320f9))
* set failure time upon failure ([#16](https://github.com/evertrust/horizon-issuer/issues/16)) ([303d245](https://github.com/evertrust/horizon-issuer/commit/303d245624ed6e9424020a969a61c889ae1a5b4e))

## [1.0.0-alpha.1](https://github.com/evertrust/horizon-issuer/compare/v1.0.0-alpha.1...v1.0.0-alpha.1) (2026-01-08)


### Features

* generate chart using helm/v2-alpha ([f21ee4e](https://github.com/evertrust/horizon-issuer/commit/f21ee4ef2f11a8071cd0f9d92cea8b78dc6945e4))
* migrate to kubebuilder v4 ([b528332](https://github.com/evertrust/horizon-issuer/commit/b52833254ae6ed0361b80ce13606388885297d58))
* use the horizon go sdk ([b2173e4](https://github.com/evertrust/horizon-issuer/commit/b2173e49c97408e20fbcbaaa5a2114cb266d5773))


### Bug Fixes

* chart test workflow ([594505c](https://github.com/evertrust/horizon-issuer/commit/594505ce0f2efd0c24930738cfc94d0cff64090e))
* chart test workflow ([ffca5b6](https://github.com/evertrust/horizon-issuer/commit/ffca5b6e733705c9744cac5568226af70e64637d))
* chart values ([e88d457](https://github.com/evertrust/horizon-issuer/commit/e88d4573f2d0778a1527d5c6a5024b4a2cf1eeee))
* **issuer:** fix annotations on ingress and certificates ([#17](https://github.com/evertrust/horizon-issuer/issues/17)) ([f14cbc3](https://github.com/evertrust/horizon-issuer/commit/f14cbc3a06932eab5fa0935c53f640f9767b230a))
* **rbac:** give get,list and watch verbs on ingresses ([47aa1c5](https://github.com/evertrust/horizon-issuer/commit/47aa1c51ce1cef3436aa266897e429b176ac158d))
* **rbac:** give get,list and watch verbs on ingresses ([1c6c1a7](https://github.com/evertrust/horizon-issuer/commit/1c6c1a7658948e7037c402a118b238174a9320f9))
* set failure time upon failure ([#16](https://github.com/evertrust/horizon-issuer/issues/16)) ([303d245](https://github.com/evertrust/horizon-issuer/commit/303d245624ed6e9424020a969a61c889ae1a5b4e))
* trigger CI after release PR merged ([cefdfcd](https://github.com/evertrust/horizon-issuer/commit/cefdfcd87f68ecd5c887e8982290d005cbe69fdc))


### Miscellaneous Chores

* fix helm chart release ([24a4605](https://github.com/evertrust/horizon-issuer/commit/24a460542bef6a44e1aafda2e8854cf7222c24c1))
* release 1.0.0-alpha.1 ([70e781d](https://github.com/evertrust/horizon-issuer/commit/70e781d0607bcbab0ce6f49c75c5f32c83e62e67))
* remove component name from tags ([901e87b](https://github.com/evertrust/horizon-issuer/commit/901e87b9846810b9754f3b5eceb1f123d70f1e84))

## [1.0.0-alpha.1](https://github.com/evertrust/horizon-issuer/compare/horizon-issuer-v1.0.0-alpha.1...horizon-issuer-v1.0.0-alpha.1) (2026-01-08)


### Features

* generate chart using helm/v2-alpha ([f21ee4e](https://github.com/evertrust/horizon-issuer/commit/f21ee4ef2f11a8071cd0f9d92cea8b78dc6945e4))
* migrate to kubebuilder v4 ([b528332](https://github.com/evertrust/horizon-issuer/commit/b52833254ae6ed0361b80ce13606388885297d58))
* use the horizon go sdk ([b2173e4](https://github.com/evertrust/horizon-issuer/commit/b2173e49c97408e20fbcbaaa5a2114cb266d5773))


### Bug Fixes

* chart test workflow ([594505c](https://github.com/evertrust/horizon-issuer/commit/594505ce0f2efd0c24930738cfc94d0cff64090e))
* chart test workflow ([ffca5b6](https://github.com/evertrust/horizon-issuer/commit/ffca5b6e733705c9744cac5568226af70e64637d))
* chart values ([e88d457](https://github.com/evertrust/horizon-issuer/commit/e88d4573f2d0778a1527d5c6a5024b4a2cf1eeee))
* **issuer:** fix annotations on ingress and certificates ([#17](https://github.com/evertrust/horizon-issuer/issues/17)) ([f14cbc3](https://github.com/evertrust/horizon-issuer/commit/f14cbc3a06932eab5fa0935c53f640f9767b230a))
* **rbac:** give get,list and watch verbs on ingresses ([47aa1c5](https://github.com/evertrust/horizon-issuer/commit/47aa1c51ce1cef3436aa266897e429b176ac158d))
* **rbac:** give get,list and watch verbs on ingresses ([1c6c1a7](https://github.com/evertrust/horizon-issuer/commit/1c6c1a7658948e7037c402a118b238174a9320f9))
* set failure time upon failure ([#16](https://github.com/evertrust/horizon-issuer/issues/16)) ([303d245](https://github.com/evertrust/horizon-issuer/commit/303d245624ed6e9424020a969a61c889ae1a5b4e))
* trigger CI after release PR merged ([cefdfcd](https://github.com/evertrust/horizon-issuer/commit/cefdfcd87f68ecd5c887e8982290d005cbe69fdc))


### Miscellaneous Chores

* fix helm chart release ([24a4605](https://github.com/evertrust/horizon-issuer/commit/24a460542bef6a44e1aafda2e8854cf7222c24c1))
* release 1.0.0-alpha.1 ([70e781d](https://github.com/evertrust/horizon-issuer/commit/70e781d0607bcbab0ce6f49c75c5f32c83e62e67))

## [1.0.0-alpha.1](https://github.com/evertrust/horizon-issuer/compare/horizon-issuer-v1.0.0-alpha.1...horizon-issuer-v1.0.0-alpha.1) (2026-01-08)


### Features

* generate chart using helm/v2-alpha ([f21ee4e](https://github.com/evertrust/horizon-issuer/commit/f21ee4ef2f11a8071cd0f9d92cea8b78dc6945e4))
* migrate to kubebuilder v4 ([b528332](https://github.com/evertrust/horizon-issuer/commit/b52833254ae6ed0361b80ce13606388885297d58))
* use the horizon go sdk ([b2173e4](https://github.com/evertrust/horizon-issuer/commit/b2173e49c97408e20fbcbaaa5a2114cb266d5773))


### Bug Fixes

* chart test workflow ([594505c](https://github.com/evertrust/horizon-issuer/commit/594505ce0f2efd0c24930738cfc94d0cff64090e))
* chart test workflow ([ffca5b6](https://github.com/evertrust/horizon-issuer/commit/ffca5b6e733705c9744cac5568226af70e64637d))
* chart values ([e88d457](https://github.com/evertrust/horizon-issuer/commit/e88d4573f2d0778a1527d5c6a5024b4a2cf1eeee))
* **issuer:** fix annotations on ingress and certificates ([#17](https://github.com/evertrust/horizon-issuer/issues/17)) ([f14cbc3](https://github.com/evertrust/horizon-issuer/commit/f14cbc3a06932eab5fa0935c53f640f9767b230a))
* **rbac:** give get,list and watch verbs on ingresses ([47aa1c5](https://github.com/evertrust/horizon-issuer/commit/47aa1c51ce1cef3436aa266897e429b176ac158d))
* **rbac:** give get,list and watch verbs on ingresses ([1c6c1a7](https://github.com/evertrust/horizon-issuer/commit/1c6c1a7658948e7037c402a118b238174a9320f9))
* set failure time upon failure ([#16](https://github.com/evertrust/horizon-issuer/issues/16)) ([303d245](https://github.com/evertrust/horizon-issuer/commit/303d245624ed6e9424020a969a61c889ae1a5b4e))
* trigger CI after release PR merged ([cefdfcd](https://github.com/evertrust/horizon-issuer/commit/cefdfcd87f68ecd5c887e8982290d005cbe69fdc))


### Miscellaneous Chores

* fix helm chart release ([24a4605](https://github.com/evertrust/horizon-issuer/commit/24a460542bef6a44e1aafda2e8854cf7222c24c1))
* release 1.0.0-alpha.1 ([70e781d](https://github.com/evertrust/horizon-issuer/commit/70e781d0607bcbab0ce6f49c75c5f32c83e62e67))

## [1.0.0-alpha.1](https://github.com/evertrust/horizon-issuer/compare/horizon-issuer-v0.3.2...horizon-issuer-v1.0.0-alpha.1) (2025-12-19)


### Features

* generate chart using helm/v2-alpha ([f21ee4e](https://github.com/evertrust/horizon-issuer/commit/f21ee4ef2f11a8071cd0f9d92cea8b78dc6945e4))
* migrate to kubebuilder v4 ([b528332](https://github.com/evertrust/horizon-issuer/commit/b52833254ae6ed0361b80ce13606388885297d58))
* use the horizon go sdk ([b2173e4](https://github.com/evertrust/horizon-issuer/commit/b2173e49c97408e20fbcbaaa5a2114cb266d5773))


### Bug Fixes

* chart test workflow ([594505c](https://github.com/evertrust/horizon-issuer/commit/594505ce0f2efd0c24930738cfc94d0cff64090e))
* chart test workflow ([ffca5b6](https://github.com/evertrust/horizon-issuer/commit/ffca5b6e733705c9744cac5568226af70e64637d))
* chart values ([e88d457](https://github.com/evertrust/horizon-issuer/commit/e88d4573f2d0778a1527d5c6a5024b4a2cf1eeee))
* **issuer:** fix annotations on ingress and certificates ([#17](https://github.com/evertrust/horizon-issuer/issues/17)) ([f14cbc3](https://github.com/evertrust/horizon-issuer/commit/f14cbc3a06932eab5fa0935c53f640f9767b230a))
* **rbac:** give get,list and watch verbs on ingresses ([47aa1c5](https://github.com/evertrust/horizon-issuer/commit/47aa1c51ce1cef3436aa266897e429b176ac158d))
* **rbac:** give get,list and watch verbs on ingresses ([1c6c1a7](https://github.com/evertrust/horizon-issuer/commit/1c6c1a7658948e7037c402a118b238174a9320f9))
* set failure time upon failure ([#16](https://github.com/evertrust/horizon-issuer/issues/16)) ([303d245](https://github.com/evertrust/horizon-issuer/commit/303d245624ed6e9424020a969a61c889ae1a5b4e))
* trigger CI after release PR merged ([cefdfcd](https://github.com/evertrust/horizon-issuer/commit/cefdfcd87f68ecd5c887e8982290d005cbe69fdc))


### Miscellaneous Chores

* release 1.0.0-alpha.1 ([70e781d](https://github.com/evertrust/horizon-issuer/commit/70e781d0607bcbab0ce6f49c75c5f32c83e62e67))

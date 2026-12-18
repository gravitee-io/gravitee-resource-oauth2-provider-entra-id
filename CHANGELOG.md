## [2.0.3](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/compare/2.0.2...2.0.3) (2026-12-18)


### Bug Fixes

* **deps:** update gravitee-plugin-common-configurations to 1.5.2 ([6ea6814](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/commit/6ea6814a7a9ed17bf6d995eb29cc16d975c8e9c8))

## [2.0.2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/compare/2.0.1...2.0.2) (2026-12-17)


### Bug Fixes

* cache the JWKS per retrieval settings ([2f8c701](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/commit/2f8c7011ee42bfa5ba1c0a58f29e8c8d1237184d))
* share the JWKS load per cache entry and release it on a failed start ([e59ffa3](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/commit/e59ffa3e6c4e12fde6577cbddfb5612bfbd62b7d))

## [2.0.1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/compare/2.0.0...2.0.1) (2026-12-16)


### Bug Fixes

* verify the authorization server certificate and hostname by default ([0d37af3](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/commit/0d37af329336cf46508698cfefaea82eea2ea407))

# [2.0.0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/compare/1.0.2...2.0.0) (2026-06-24)


### Bug Fixes

* bump apim dependency to 4.12.0-milestone.1 ([66c8456](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/commit/66c8456f3be01a6f560dbd427f93c4f5eab39c13))


### Features

* upgrade to vertx 5 ([4012fb3](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/commit/4012fb3268927176c2e578d3cbe79d422bec4a84))


### BREAKING CHANGES

* upgrade to vertx 5.x

## [1.0.2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/compare/1.0.1...1.0.2) (2026-05-15)


### Bug Fixes

* JWKS resolution based on vertx to avoid thread blocked with Java IO ([#4](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/issues/4)) ([aee6aa8](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/commit/aee6aa8d3352b72e904258e4927fb820120c6b57))

## [1.0.1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/compare/1.0.0...1.0.1) (2026-04-16)


### Bug Fixes

* include the scopes when returning the protected resource metadata from the oauth2 policy ([8f6cbab](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/commit/8f6cbab241e7f378846195f69c593f4bc2796069))

# 1.0.0 (2026-03-27)


### Features

* Initial implementation of the Entra ID oauth2 resource ([f93ed96](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/commit/f93ed96f1bc2944eaab069bbe1a791de0924369f))

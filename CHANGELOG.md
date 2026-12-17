## [1.0.3](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/compare/1.0.2...1.0.3) (2026-12-17)


### Bug Fixes

* cache the JWKS per retrieval settings ([9cd0b04](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/commit/9cd0b040bbf31e0686b47b93e99110b2240d4efc))
* share the JWKS load per cache entry and release it on a failed start ([4a93afc](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/commit/4a93afc562ec141bc3da896ae33799cc5696e6a3))

## [1.0.2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/compare/1.0.1...1.0.2) (2026-05-15)


### Bug Fixes

* JWKS resolution based on vertx to avoid thread blocked with Java IO ([#4](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/issues/4)) ([aee6aa8](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/commit/aee6aa8d3352b72e904258e4927fb820120c6b57))

## [1.0.1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/compare/1.0.0...1.0.1) (2026-04-16)


### Bug Fixes

* include the scopes when returning the protected resource metadata from the oauth2 policy ([8f6cbab](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/commit/8f6cbab241e7f378846195f69c593f4bc2796069))

# 1.0.0 (2026-03-27)


### Features

* Initial implementation of the Entra ID oauth2 resource ([f93ed96](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-entra-id/commit/f93ed96f1bc2944eaab069bbe1a791de0924369f))

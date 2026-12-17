/*
 * Copyright © 2015 The Gravitee team (http://gravitee.io)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.gravitee.resource.oauth2.entraid.jwk;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.proc.SecurityContext;
import io.gravitee.resource.oauth2.entraid.contentretriever.Content;
import io.gravitee.resource.oauth2.entraid.contentretriever.ContentRetriever;
import io.reactivex.rxjava3.core.Single;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class JWKSUrlJWKSourceResolverTest {

    private static final JWKSelector ANY_KEY = new JWKSelector(new JWKMatcher.Builder().build());

    private static RSAKey serverKey;
    private static RSAKey proxyKey;

    private String jwksUrl;

    @BeforeAll
    static void generateKeys() throws Exception {
        serverKey = generateKey("server");
        proxyKey = generateKey("proxy");
    }

    @BeforeEach
    void before() {
        // A url of its own per test: the cache is static.
        jwksUrl = "https://login.example.com/" + UUID.randomUUID() + "/discovery/v2.0/keys";
    }

    @Test
    void should_not_share_keys_between_resolvers_with_different_retrievers() throws Exception {
        var direct = new JWKSUrlJWKSourceResolver<>(jwksUrl, new StaticRetriever("strict", serverKey));
        var proxied = new JWKSUrlJWKSourceResolver<>(jwksUrl, new StaticRetriever("proxied", proxyKey));

        proxied.initialize().blockingAwait();
        direct.initialize().blockingAwait();

        assertThat(keyIds(direct)).containsExactly("server");
        assertThat(keyIds(proxied)).containsExactly("proxy");
    }

    @Test
    void should_load_keys_once_for_resolvers_with_the_same_retrieval_scope() throws Exception {
        StaticRetriever first = new StaticRetriever("default", serverKey);
        StaticRetriever second = new StaticRetriever("default", serverKey);
        var firstResolver = new JWKSUrlJWKSourceResolver<>(jwksUrl, first);
        var secondResolver = new JWKSUrlJWKSourceResolver<>(jwksUrl, second);

        firstResolver.initialize().blockingAwait();
        secondResolver.initialize().blockingAwait();

        assertThat(keyIds(secondResolver)).containsExactly("server");
        assertThat(first.calls.get() + second.calls.get()).isEqualTo(1);
    }

    @Test
    void should_keep_keys_while_another_resolver_uses_them() throws Exception {
        var firstResolver = new JWKSUrlJWKSourceResolver<>(jwksUrl, new StaticRetriever("default", serverKey));
        var secondResolver = new JWKSUrlJWKSourceResolver<>(jwksUrl, new StaticRetriever("default", serverKey));
        firstResolver.initialize().blockingAwait();
        secondResolver.initialize().blockingAwait();

        firstResolver.release();

        assertThat(keyIds(secondResolver)).containsExactly("server");
        assertThat(entry("default").users()).isEqualTo(1);
    }

    @Test
    void should_remove_keys_once_the_last_resolver_is_released() throws Exception {
        var firstResolver = new JWKSUrlJWKSourceResolver<>(jwksUrl, new StaticRetriever("default", serverKey));
        var secondResolver = new JWKSUrlJWKSourceResolver<>(jwksUrl, new StaticRetriever("default", serverKey));
        firstResolver.initialize().blockingAwait();
        secondResolver.initialize().blockingAwait();

        firstResolver.release();
        secondResolver.release();

        assertThat(entry("default")).isNull();
    }

    @Test
    void should_count_a_resolver_once_however_often_it_is_initialized_or_released() throws Exception {
        var firstResolver = new JWKSUrlJWKSourceResolver<>(jwksUrl, new StaticRetriever("default", serverKey));
        var secondResolver = new JWKSUrlJWKSourceResolver<>(jwksUrl, new StaticRetriever("default", serverKey));
        firstResolver.initialize().blockingAwait();
        firstResolver.initialize().blockingAwait();
        secondResolver.initialize().blockingAwait();

        firstResolver.release();
        firstResolver.release();

        assertThat(keyIds(secondResolver)).containsExactly("server");
        assertThat(entry("default").users()).isEqualTo(1);
    }

    private JWKSUrlJWKSourceResolver.CacheEntry entry(String retrievalScope) {
        return JWKSUrlJWKSourceResolver.cache.get(new JWKSUrlJWKSourceResolver.CacheKey(jwksUrl, retrievalScope));
    }

    private static List<String> keyIds(JWKSUrlJWKSourceResolver<SecurityContext> resolver) throws Exception {
        return resolver.get(ANY_KEY, null).stream().map(JWK::getKeyID).toList();
    }

    private static RSAKey generateKey(String keyId) throws Exception {
        return new RSAKeyGenerator(2048).keyID(keyId).algorithm(JWSAlgorithm.RS256).keyUse(KeyUse.SIGNATURE).generate();
    }

    /**
     * Serves the same key set for any location, standing for a retriever whose settings (proxy, TLS) decide what it gets.
     */
    private static final class StaticRetriever implements ContentRetriever {

        private final String retrievalScope;
        private final String jwks;
        private final AtomicInteger calls = new AtomicInteger();

        StaticRetriever(String retrievalScope, RSAKey key) {
            this.retrievalScope = retrievalScope;
            this.jwks = new JWKSet(key.toPublicJWK()).toString();
        }

        @Override
        public Single<Content> retrieve(String location) {
            return Single.fromCallable(() -> {
                calls.incrementAndGet();
                return new Content(jwks, "application/json");
            });
        }

        @Override
        public String retrievalScope() {
            return retrievalScope;
        }
    }
}

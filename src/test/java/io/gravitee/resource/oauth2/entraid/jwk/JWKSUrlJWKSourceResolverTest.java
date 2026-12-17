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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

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
import io.reactivex.rxjava3.observers.TestObserver;
import io.reactivex.rxjava3.subjects.SingleSubject;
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

    @Test
    void should_release_a_resolver_whose_first_load_fails() {
        var resolver = new JWKSUrlJWKSourceResolver<>(jwksUrl, new FailingRetriever("default"));

        assertThatThrownBy(() -> resolver.initialize().blockingAwait()).isInstanceOf(JWKSUrlJWKSourceResolver.ResolutionException.class);

        assertThat(entry("default")).isNull();
    }

    @Test
    void should_share_a_load_in_flight_between_resolvers_with_the_same_retrieval_scope() throws Exception {
        PendingRetriever retriever = new PendingRetriever("default");
        var firstResolver = new JWKSUrlJWKSourceResolver<>(jwksUrl, retriever);
        var secondResolver = new JWKSUrlJWKSourceResolver<>(jwksUrl, retriever);

        TestObserver<Void> first = firstResolver.initialize().test();
        TestObserver<Void> second = secondResolver.initialize().test();
        retriever.serve(serverKey);

        first.assertComplete();
        second.assertComplete();
        assertThat(retriever.calls.get()).isEqualTo(1);
        assertThat(keyIds(firstResolver)).containsExactly("server");
        assertThat(keyIds(secondResolver)).containsExactly("server");
    }

    @Test
    void should_drop_keys_loaded_after_the_last_resolver_is_released() throws Exception {
        PendingRetriever retriever = new PendingRetriever("default");
        var resolver = new JWKSUrlJWKSourceResolver<>(jwksUrl, retriever);
        TestObserver<Void> load = resolver.initialize().test();

        resolver.release();
        retriever.serve(serverKey);

        load.assertComplete();
        assertThat(entry("default")).isNull();
        assertThat(keyIds(resolver)).isEmpty();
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

    /**
     * Fails every retrieval, standing for an unreachable JWKS url.
     */
    private record FailingRetriever(String retrievalScope) implements ContentRetriever {
        @Override
        public Single<Content> retrieve(String location) {
            return Single.error(new IllegalStateException("unreachable"));
        }
    }

    /**
     * Holds every retrieval until {@link #serve(RSAKey)} is called, standing for a slow JWKS url.
     */
    private static final class PendingRetriever implements ContentRetriever {

        private final String retrievalScope;
        private final SingleSubject<Content> response = SingleSubject.create();
        private final AtomicInteger calls = new AtomicInteger();

        PendingRetriever(String retrievalScope) {
            this.retrievalScope = retrievalScope;
        }

        void serve(RSAKey key) {
            response.onSuccess(new Content(new JWKSet(key.toPublicJWK()).toString(), "application/json"));
        }

        @Override
        public Single<Content> retrieve(String location) {
            return Single.defer(() -> {
                calls.incrementAndGet();
                return response;
            });
        }

        @Override
        public String retrievalScope() {
            return retrievalScope;
        }
    }
}

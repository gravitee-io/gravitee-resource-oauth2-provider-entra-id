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

import static io.gravitee.common.http.HttpStatusCode.INTERNAL_SERVER_ERROR_500;

import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.gravitee.gateway.reactive.api.ExecutionFailure;
import io.gravitee.resource.oauth2.entraid.contentretriever.Content;
import io.gravitee.resource.oauth2.entraid.contentretriever.ContentRetriever;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.reactivex.rxjava3.core.Completable;
import io.reactivex.rxjava3.core.Maybe;
import io.reactivex.rxjava3.core.Single;
import io.reactivex.rxjava3.schedulers.Schedulers;
import java.text.ParseException;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.NestedExceptionUtils;

/**
 * Specific implementation of {@link JWKSource} allowing retrieve the JWKS from an url and triggering refresh every {@link #JWKS_REFRESH_INTERVAL} in background.
 * If an error occurred during background refresh, previous version is kept to limit negative impacts.
 *
 * @author Jeoffrey HAEYAERT (jeoffrey.haeyaert at graviteesource.com)
 * @author GraviteeSource Team
 */
public class JWKSUrlJWKSourceResolver<C extends SecurityContext> implements JWKSource<C> {

    private static final Logger log = LoggerFactory.getLogger(JWKSUrlJWKSourceResolver.class);

    public static final String JWKS_RESOLUTION_ERROR_KEY = "ENTRAID_JWKS_RESOLUTION_ERROR";

    private static final Duration JWKS_REFRESH_INTERVAL = Duration.ofMinutes(5);

    private final String jwksUrl;
    private final CacheKey cacheKey;
    private final AtomicBoolean refreshing;
    private final AtomicBoolean registered;
    private final ContentRetriever contentRetriever;

    /**
     * Cache shared across the whole platform, so that resolvers retrieving the same JWKS url the same way load it only once.
     * Keyed by url and retrieval scope: keys retrieved with some proxy or TLS settings are never served to resolvers using
     * other ones. An entry is removed once the last resolver using it is released.
     */
    static final ConcurrentHashMap<CacheKey, CacheEntry> cache = new ConcurrentHashMap<>();

    /**
     * Identifies a cached JWKS: its url and the scope of the retriever it was loaded with.
     */
    record CacheKey(String url, String retrievalScope) {}

    static final class CacheEntry {

        private volatile CachedJWKSource<SecurityContext> source;

        /** Number of registered resolvers, only updated inside {@link ConcurrentHashMap#compute}. */
        private int users;

        CachedJWKSource<SecurityContext> source() {
            return source;
        }

        int users() {
            return users;
        }
    }

    public JWKSUrlJWKSourceResolver(String jwksUrl, ContentRetriever contentRetriever) {
        this.jwksUrl = jwksUrl;
        this.cacheKey = new CacheKey(jwksUrl, contentRetriever.retrievalScope());
        this.refreshing = new AtomicBoolean(false);
        this.registered = new AtomicBoolean(false);
        this.contentRetriever = contentRetriever;
    }

    @Override
    public List<JWK> get(JWKSelector jwkSelector, C context) throws KeySourceException {
        CachedJWKSource<SecurityContext> cachedJWKSource = cachedSource();

        if (cachedJWKSource != null) {
            if (cachedJWKSource.isCacheExpired(JWKS_REFRESH_INTERVAL)) {
                backgroundRefresh();
            }

            return cachedJWKSource.get(jwkSelector, context);
        }

        return Collections.emptyList();
    }

    /**
     * Registers this resolver as a user of its cache entry and loads the JWKS if the entry has none yet.
     * Must be balanced by a call to {@link #release()}.
     */
    public Completable initialize() {
        if (registered.compareAndSet(false, true)) {
            cache.compute(cacheKey, (key, entry) -> {
                CacheEntry registeredEntry = entry == null ? new CacheEntry() : entry;
                registeredEntry.users++;
                return registeredEntry;
            });
        }

        if (cachedSource() == null) {
            return load();
        }

        return Completable.complete();
    }

    /**
     * Unregisters this resolver from its cache entry, removing the entry when no other resolver uses it.
     */
    public void release() {
        if (registered.compareAndSet(true, false)) {
            cache.computeIfPresent(cacheKey, (key, entry) -> --entry.users == 0 ? null : entry);
        }
    }

    private CachedJWKSource<SecurityContext> cachedSource() {
        CacheEntry entry = cache.get(cacheKey);
        return entry == null ? null : entry.source;
    }

    private void store(CachedJWKSource<SecurityContext> jwkSource) {
        // Keys loaded after the last user released the entry are dropped.
        cache.computeIfPresent(cacheKey, (key, entry) -> {
            entry.source = jwkSource;
            return entry;
        });
    }

    private Completable load() {
        if (refreshing.compareAndSet(false, true)) {
            return contentRetriever
                .retrieve(jwksUrl)
                .onErrorResumeNext(throwable ->
                    Single.error(new ResolutionException("Failed to retrieve JWKS from url " + jwksUrl, throwable))
                )
                .flatMapMaybe(this::readJwkSourceFromResource)
                .map(CachedJWKSource::new)
                .doOnSuccess(this::store)
                .doFinally(() -> refreshing.set(false))
                .ignoreElement();
        }

        return Completable.complete();
    }

    private void backgroundRefresh() {
        load()
            .subscribeOn(Schedulers.io())
            .subscribe(
                () -> log.debug("JWKS from url {} has been refreshed", jwksUrl),
                throwable ->
                    log.error(
                        "An error occurred when trying to background refresh the JWK from url {}. Previous JWKS kept untouched.",
                        jwksUrl,
                        throwable
                    )
            );
    }

    private Maybe<JWKSource<SecurityContext>> readJwkSourceFromResource(Content content) {
        try {
            JWKSet parsedJWKSet = JWKSet.parse(content.content());
            ImmutableJWKSet<SecurityContext> jwkSet = new ImmutableJWKSet<>(parsedJWKSet);
            return Maybe.just(jwkSet);
        } catch (ParseException e) {
            return Maybe.error(new ResolutionException("Failed to parse JWKS retrieved from url " + jwksUrl, e));
        }
    }

    public static final class ResolutionException extends RuntimeException {

        private final ExecutionFailure failure;

        public ResolutionException(String message, Throwable cause) {
            super(message, cause);
            Throwable mostSpecific = NestedExceptionUtils.getMostSpecificCause(cause);
            String mostSpecificMessage = Optional.ofNullable(mostSpecific.getMessage()).map(String::trim).orElse("");
            String combinedMessage = mostSpecificMessage.isEmpty() ? message : message + " - " + mostSpecificMessage;
            this.failure = new ExecutionFailure(INTERNAL_SERVER_ERROR_500)
                .key(JWKS_RESOLUTION_ERROR_KEY)
                .message(HttpResponseStatus.INTERNAL_SERVER_ERROR.reasonPhrase())
                .cause(new RuntimeException(combinedMessage));
        }

        public ExecutionFailure failure() {
            return failure;
        }
    }
}

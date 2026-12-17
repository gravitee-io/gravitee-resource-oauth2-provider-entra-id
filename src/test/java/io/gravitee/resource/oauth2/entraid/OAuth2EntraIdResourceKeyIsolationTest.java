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
package io.gravitee.resource.oauth2.entraid;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.assertj.core.api.Assertions.assertThat;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.gravitee.el.TemplateEngine;
import io.gravitee.el.spel.context.SecuredResolver;
import io.gravitee.node.api.Node;
import io.gravitee.node.api.configuration.Configuration;
import io.gravitee.plugin.configurations.http.HttpProxyOptions;
import io.gravitee.resource.api.AbstractConfigurableResource;
import io.gravitee.resource.oauth2.entraid.configuration.OAuth2EntraIdResourceConfiguration;
import io.vertx.rxjava3.core.Vertx;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/**
 * Two resources of one tenant on the same gateway: one of them fetches the keys through a proxy serving a key set of its own.
 */
@ExtendWith(MockitoExtension.class)
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OAuth2EntraIdResourceKeyIsolationTest {

    private static final String AUDIENCE = "api://my-api-client-id";
    private static final String KEY_ID = "same-key-id";

    @Mock
    private Node node;

    @Mock
    private Configuration nodeConfiguration;

    private WireMockServer microsoft;
    private WireMockServer proxyServer;
    private Vertx vertx;
    private String tenantId;
    private RSAKey serverKey;
    private RSAKey proxyKey;
    private OAuth2EntraIdResource direct;
    private OAuth2EntraIdResource proxied;
    private final List<OAuth2EntraIdResource> started = new ArrayList<>();

    @BeforeEach
    void before() throws Exception {
        SecuredResolver.initialize(null);
        vertx = Vertx.vertx();
        // A tenant of its own: the key cache is static.
        tenantId = UUID.randomUUID().toString();
        serverKey = generateKey();
        proxyKey = generateKey();

        microsoft = new WireMockServer(wireMockConfig().dynamicPort());
        microsoft.start();
        microsoft.stubFor(get(urlEqualTo(jwksPath())).willReturn(aResponse().withStatus(200).withBody(jwks(serverKey))));

        proxyServer = new WireMockServer(wireMockConfig().dynamicPort());
        proxyServer.start();
        proxyServer.stubFor(get(urlEqualTo(jwksPath())).willReturn(aResponse().withStatus(200).withBody(jwks(proxyKey))));

        direct = resource(new HttpProxyOptions());
        proxied = resource(HttpProxyOptions.builder().enabled(true).host("localhost").port(proxyServer.port()).build());
    }

    @AfterEach
    void after() throws Exception {
        for (OAuth2EntraIdResource resource : started) {
            resource.doStop();
        }
        microsoft.stop();
        proxyServer.stop();
        vertx.close().blockingAwait();
    }

    @Test
    void should_not_verify_tokens_with_keys_another_resource_retrieved_through_a_proxy() throws Exception {
        start(proxied);
        start(direct);

        String proxyKeyToken = signedToken(proxyKey);

        assertThat(introspect(proxied, proxyKeyToken)).as("the proxied resource got its keys from its proxy").isTrue();
        assertThat(introspect(direct, proxyKeyToken)).isFalse();
        assertThat(introspect(direct, signedToken(serverKey))).isTrue();
    }

    @Test
    void should_keep_its_keys_when_a_resource_sharing_them_stops() throws Exception {
        OAuth2EntraIdResource other = resource(new HttpProxyOptions());
        start(other);
        start(direct);

        other.doStop();
        started.remove(other);

        assertThat(introspect(direct, signedToken(serverKey))).isTrue();
    }

    private void start(OAuth2EntraIdResource resource) throws Exception {
        resource.doStart();
        started.add(resource);
    }

    private OAuth2EntraIdResource resource(HttpProxyOptions proxy) throws Exception {
        TestDeploymentContext deploymentContext = new TestDeploymentContext(TemplateEngine.templateEngine());
        deploymentContext.addComponent(Vertx.class, vertx);
        deploymentContext.addComponent(Node.class, node);
        deploymentContext.addComponent(Configuration.class, nodeConfiguration);

        OAuth2EntraIdResource resource = new OAuth2EntraIdResource();
        resource.setDeploymentContext(deploymentContext);
        resource.setMicrosoftBaseUrl(microsoft.baseUrl());

        OAuth2EntraIdResourceConfiguration configuration = new OAuth2EntraIdResourceConfiguration();
        configuration.setTenantId(tenantId);
        configuration.setAudience(AUDIENCE);
        configuration.setHttpProxyOptions(proxy);

        Field configurationField = AbstractConfigurableResource.class.getDeclaredField("configuration");
        configurationField.setAccessible(true);
        configurationField.set(resource, configuration);
        return resource;
    }

    private boolean introspect(OAuth2EntraIdResource resource, String token) {
        AtomicReference<Boolean> success = new AtomicReference<>();
        resource.introspect(token, response -> success.set(response.isSuccess()));
        Awaitility.await()
            .atMost(10, TimeUnit.SECONDS)
            .until(() -> success.get() != null);
        return success.get();
    }

    private String signedToken(RSAKey signingKey) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
            .issuer(microsoft.baseUrl() + "/" + tenantId + "/v2.0")
            .audience(AUDIENCE)
            .subject("user")
            .claim("oid", "user-oid")
            .claim("tid", tenantId)
            .claim("ver", "2.0")
            .issueTime(new Date())
            .notBeforeTime(new Date())
            .expirationTime(new Date(System.currentTimeMillis() + 3_600_000L))
            .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(KEY_ID).build(), claims);
        jwt.sign(new RSASSASigner(signingKey));
        return jwt.serialize();
    }

    private String jwksPath() {
        return "/" + tenantId + "/discovery/v2.0/keys";
    }

    private static String jwks(RSAKey key) {
        return new JWKSet(key.toPublicJWK()).toString();
    }

    private static RSAKey generateKey() throws Exception {
        return new RSAKeyGenerator(2048).keyID(KEY_ID).algorithm(JWSAlgorithm.RS256).keyUse(KeyUse.SIGNATURE).generate();
    }
}

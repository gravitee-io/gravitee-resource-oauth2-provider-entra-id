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
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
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
import io.gravitee.node.container.spring.SpringEnvironmentConfiguration;
import io.gravitee.resource.api.AbstractConfigurableResource;
import io.gravitee.resource.oauth2.api.OAuth2Response;
import io.gravitee.resource.oauth2.entraid.configuration.OAuth2EntraIdResourceConfiguration;
import io.vertx.rxjava3.core.Vertx;
import java.lang.reflect.Field;
import java.util.Date;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.slf4j.LoggerFactory;
import org.springframework.core.env.StandardEnvironment;

/**
 * Starts the resource through doStart (configuration evaluation included) against an HTTPS server with a self-signed
 * certificate serving the Entra ID keys, and checks which SSL settings the HTTP client really uses.
 */
@ExtendWith(MockitoExtension.class)
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class OAuth2EntraIdResourceSslStartupTest {

    private static final String TENANT_ID = "my-tenant-id";
    private static final String AUDIENCE = "api://my-api-client-id";
    private static final String JWKS_PATH = "/" + TENANT_ID + "/discovery/v2.0/keys";
    private static final String WARNING = "the authorization server certificate is not fully verified";
    private static final ObjectMapper MAPPER = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    @RegisterExtension
    static WireMockExtension wiremock = WireMockExtension.newInstance().options(wireMockConfig().dynamicPort().dynamicHttpsPort()).build();

    private static TemplateEngine templateEngine;
    private static RSAKey signingKey;

    @Mock
    private Node node;

    private ListAppender<ILoggingEvent> logs;
    private Vertx vertx;
    private OAuth2EntraIdResource resource;
    private String baseUrl;

    @BeforeAll
    static void init() throws Exception {
        SecuredResolver.initialize(null);
        templateEngine = TemplateEngine.templateEngine();
        signingKey = new RSAKeyGenerator(2048).keyID("ssl-test-key").algorithm(JWSAlgorithm.RS256).keyUse(KeyUse.SIGNATURE).generate();
    }

    @BeforeEach
    void before() {
        wiremock.stubFor(
            get(urlEqualTo(JWKS_PATH)).willReturn(aResponse().withStatus(200).withBody(new JWKSet(signingKey.toPublicJWK()).toString()))
        );
        logs = new ListAppender<>();
        logs.start();
        ((Logger) LoggerFactory.getLogger(OAuth2EntraIdResource.class)).addAppender(logs);
    }

    @AfterEach
    void after() throws Exception {
        ((Logger) LoggerFactory.getLogger(OAuth2EntraIdResource.class)).detachAppender(logs);
        if (resource != null) {
            resource.doStop();
        }
        if (vertx != null) {
            vertx.close().blockingAwait();
        }
    }

    @Nested
    class Without_ssl_settings {

        @Test
        void should_not_load_keys_from_an_untrusted_jwks_server() {
            assertThatThrownBy(() -> startOverHttps("")).hasMessageContaining("Failed to retrieve JWKS");
            wiremock.verify(0, getRequestedFor(urlEqualTo(JWKS_PATH)));
        }

        @Test
        void should_keep_secure_ssl_settings_after_configuration_evaluation() throws Exception {
            startOverHttpsIgnoringJwksFailure("");

            assertThat(resource.configuration().getSslOptions().isTrustAll()).isFalse();
            assertThat(resource.configuration().getSslOptions().isHostnameVerifier()).isTrue();
        }

        @Test
        void should_not_load_keys_from_an_untrusted_jwks_server_when_ssl_is_null() {
            assertThatThrownBy(() -> startOverHttps(",\"ssl\":null")).hasMessageContaining("Failed to retrieve JWKS");
            wiremock.verify(0, getRequestedFor(urlEqualTo(JWKS_PATH)));
        }

        @Test
        void should_not_log_a_warning() throws Exception {
            startOverHttpsIgnoringJwksFailure("");

            assertThat(warnings()).isEmpty();
        }
    }

    @Nested
    class With_explicit_ssl_settings {

        @Test
        void should_fetch_the_keys_when_trust_all_is_enabled() throws Exception {
            startOverHttps(ssl(true, false));

            assertThat(introspect(validToken()).isSuccess()).isTrue();
        }

        @ParameterizedTest(name = "trustAll={0}, hostnameVerifier={1}")
        @CsvSource({ "true, false", "true, true", "false, false" })
        void should_warn_when_certificate_or_hostname_verification_is_disabled(boolean trustAll, boolean hostnameVerifier)
            throws Exception {
            startOverHttpsIgnoringJwksFailure(ssl(trustAll, hostnameVerifier));

            assertThat(warnings())
                .singleElement()
                .asString()
                .contains("tenant '" + TENANT_ID + "'", "trustAll=" + trustAll, "hostnameVerifier=" + hostnameVerifier);
        }

        @Test
        void should_not_warn_with_secure_settings() throws Exception {
            startOverHttpsIgnoringJwksFailure(ssl(false, true));

            assertThat(warnings()).isEmpty();
        }

        @Test
        void should_not_warn_for_an_http_server() throws Exception {
            start("http://localhost:" + wiremock.getPort(), ssl(true, false));

            assertThat(warnings()).isEmpty();
        }
    }

    private void startOverHttps(String ssl) throws Exception {
        start("https://localhost:" + wiremock.getHttpsPort(), ssl);
    }

    /** Starts the resource; a JWKS pre-load failure (untrusted certificate) makes doStart throw after the SSL settings are applied. */
    private void startOverHttpsIgnoringJwksFailure(String ssl) {
        try {
            startOverHttps(ssl);
        } catch (Exception e) {
            assertThat(e).hasMessageContaining("Failed to retrieve JWKS");
        }
    }

    private void start(String microsoftBaseUrl, String ssl) throws Exception {
        baseUrl = microsoftBaseUrl;
        TestDeploymentContext deploymentContext = new TestDeploymentContext(templateEngine);
        vertx = Vertx.vertx();
        deploymentContext.addComponent(Vertx.class, vertx);
        deploymentContext.addComponent(Node.class, node);
        deploymentContext.addComponent(Configuration.class, new SpringEnvironmentConfiguration(new StandardEnvironment()));

        resource = new OAuth2EntraIdResource();
        resource.setDeploymentContext(deploymentContext);
        resource.setMicrosoftBaseUrl(microsoftBaseUrl);

        Field configurationField = AbstractConfigurableResource.class.getDeclaredField("configuration");
        configurationField.setAccessible(true);
        configurationField.set(
            resource,
            MAPPER.readValue(
                "{\"tenantId\":\"" + TENANT_ID + "\",\"audience\":\"" + AUDIENCE + "\"" + ssl + "}",
                OAuth2EntraIdResourceConfiguration.class
            )
        );
        resource.doStart();
    }

    private String validToken() throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
            .issuer(baseUrl + "/" + TENANT_ID + "/v2.0")
            .audience(AUDIENCE)
            .subject("ssl-test")
            .claim("oid", "ssl-test-oid")
            .claim("tid", TENANT_ID)
            .claim("ver", "2.0")
            .issueTime(new Date())
            .notBeforeTime(new Date())
            .expirationTime(new Date(System.currentTimeMillis() + 3_600_000L))
            .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signingKey.getKeyID()).build(), claims);
        jwt.sign(new RSASSASigner(signingKey));
        return jwt.serialize();
    }

    private OAuth2Response introspect(String token) throws Exception {
        CompletableFuture<OAuth2Response> response = new CompletableFuture<>();
        resource.introspect(token, response::complete);
        return response.get(10, TimeUnit.SECONDS);
    }

    private static String ssl(boolean trustAll, boolean hostnameVerifier) {
        return ",\"ssl\":{\"trustAll\":" + trustAll + ",\"hostnameVerifier\":" + hostnameVerifier + "}";
    }

    private List<String> warnings() {
        return logs.list
            .stream()
            .filter(event -> event.getLevel() == Level.WARN)
            .map(ILoggingEvent::getFormattedMessage)
            .filter(message -> message.contains(WARNING))
            .toList();
    }
}

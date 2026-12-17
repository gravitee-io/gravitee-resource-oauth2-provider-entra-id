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
package io.gravitee.resource.oauth2.entraid.contentretriever.vertx;

import static org.assertj.core.api.Assertions.assertThat;

import io.gravitee.plugin.configurations.http.HttpProxyOptions;
import io.gravitee.plugin.configurations.ssl.SslOptions;
import io.gravitee.plugin.configurations.ssl.pem.PEMKeyStore;
import io.gravitee.plugin.configurations.ssl.pem.PEMTrustStore;
import io.gravitee.plugin.configurations.ssl.pkcs12.PKCS12TrustStore;
import io.gravitee.resource.oauth2.entraid.configuration.OAuth2EntraIdResourceConfiguration;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class VertxContentRetrieverTest {

    private static final String TRUST_STORE_CONTENT = "-----BEGIN CERTIFICATE-----";

    @Test
    void should_give_the_same_retrieval_scope_to_the_same_settings() {
        assertThat(VertxContentRetriever.retrievalScope(configuration(c -> {})))
            .isEqualTo(VertxContentRetriever.retrievalScope(configuration(c -> {})))
            .hasSize(64);
    }

    @Test
    void should_ignore_settings_that_do_not_change_the_retrieval() {
        assertThat(VertxContentRetriever.retrievalScope(configuration(c -> c.setTenantId("other-tenant")))).isEqualTo(
            VertxContentRetriever.retrievalScope(configuration(c -> {}))
        );
    }

    @Test
    void should_give_another_retrieval_scope_to_another_trust_store_type_with_the_same_content() {
        assertThat(
            scope(SslOptions.builder().trustStore(new PKCS12TrustStore(null, TRUST_STORE_CONTENT, null, null)).build())
        ).isNotEqualTo(scope(SslOptions.builder().trustStore(new PEMTrustStore(null, TRUST_STORE_CONTENT)).build()));
    }

    @Test
    void should_give_another_retrieval_scope_to_a_client_key_store() {
        assertThat(
            scope(
                SslOptions.builder()
                    .trustStore(new PEMTrustStore(null, TRUST_STORE_CONTENT))
                    .keyStore(new PEMKeyStore(null, "-----BEGIN PRIVATE KEY-----", null, "-----BEGIN CERTIFICATE-----"))
                    .build()
            )
        ).isNotEqualTo(scope(SslOptions.builder().trustStore(new PEMTrustStore(null, TRUST_STORE_CONTENT)).build()));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("retrievalSettings")
    void should_give_another_retrieval_scope_to_other_settings(String setting, Consumer<OAuth2EntraIdResourceConfiguration> change) {
        assertThat(VertxContentRetriever.retrievalScope(configuration(change))).isNotEqualTo(
            VertxContentRetriever.retrievalScope(configuration(c -> {}))
        );
    }

    static Stream<Arguments> retrievalSettings() {
        return Stream.of(
            Arguments.of("proxy enabled", (Consumer<OAuth2EntraIdResourceConfiguration>) c -> c.getHttpProxyOptions().setEnabled(true)),
            Arguments.of(
                "proxy host",
                (Consumer<OAuth2EntraIdResourceConfiguration>) c -> c.getHttpProxyOptions().setHost("other-proxy.example.com")
            ),
            Arguments.of("proxy port", (Consumer<OAuth2EntraIdResourceConfiguration>) c -> c.getHttpProxyOptions().setPort(3129)),
            Arguments.of(
                "proxy password",
                (Consumer<OAuth2EntraIdResourceConfiguration>) c -> c.getHttpProxyOptions().setPassword("other")
            ),
            Arguments.of(
                "system proxy",
                (Consumer<OAuth2EntraIdResourceConfiguration>) c -> c.getHttpProxyOptions().setUseSystemProxy(true)
            ),
            Arguments.of(
                "trust all",
                (Consumer<OAuth2EntraIdResourceConfiguration>) c -> c.setSslOptions(SslOptions.builder().trustAll(true).build())
            ),
            Arguments.of(
                "hostname verification",
                (Consumer<OAuth2EntraIdResourceConfiguration>) c -> c.setSslOptions(SslOptions.builder().hostnameVerifier(false).build())
            ),
            Arguments.of(
                "trust store content",
                (Consumer<OAuth2EntraIdResourceConfiguration>) c ->
                    c.setSslOptions(SslOptions.builder().trustStore(new PEMTrustStore(null, "-----BEGIN CERTIFICATE-----")).build())
            ),
            Arguments.of(
                "connect timeout",
                (Consumer<OAuth2EntraIdResourceConfiguration>) c -> c.getHttpClientOptions().setConnectTimeout(1)
            )
        );
    }

    private static String scope(SslOptions sslOptions) {
        return VertxContentRetriever.retrievalScope(configuration(c -> c.setSslOptions(sslOptions)));
    }

    private static OAuth2EntraIdResourceConfiguration configuration(Consumer<OAuth2EntraIdResourceConfiguration> change) {
        OAuth2EntraIdResourceConfiguration configuration = new OAuth2EntraIdResourceConfiguration();
        configuration.setTenantId("my-tenant");
        configuration.setAudience("api://my-api");
        configuration.setHttpProxyOptions(HttpProxyOptions.builder().host("proxy.example.com").port(3128).password("secret").build());
        change.accept(configuration);
        return configuration;
    }
}

package net.hugmesh.gateway.config;

import org.junit.jupiter.api.Test;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.web.server.authentication.ServerAuthenticationConverter;
import reactor.test.StepVerifier;

import static org.assertj.core.api.Assertions.assertThat;

/** Which bearers the resource server is asked to authenticate (see {@link SecurityConfig#homeserverAwareBearerConverter()}). */
class SecurityConfigHomeserverBearerTest {

    private static final String JWT = "aaa.bbb.ccc";
    private static final String OPAQUE = "syt_bm9wZQ_abcdef";

    private final ServerAuthenticationConverter converter = SecurityConfig.homeserverAwareBearerConverter();

    private static MockServerWebExchange get(String path, String authorization) {
        MockServerHttpRequest.BaseBuilder<?> b = MockServerHttpRequest.get(path);
        if (authorization != null) {
            b.header("Authorization", authorization);
        }
        return MockServerWebExchange.from(b);
    }

    @Test
    void anOpaqueBearer_onEveryHomeserverPath_isLeftUnauthenticated() {
        for (String path : new String[] {"/_matrix/client/v3/sync", "/api/v1/timelines/home", "/api/v2/search",
                "/oauth/token", "/.well-known/matrix/client"}) {
            StepVerifier.create(converter.convert(get(path, "Bearer " + OPAQUE))).as(path).verifyComplete();
        }
    }

    @Test
    void aJwtShapedBearer_onAHomeserverPath_isStillAuthenticated() {
        // our own UIs, proxied with the user's session
        StepVerifier.create(converter.convert(get("/api/v1/timelines/home", "Bearer " + JWT)))
                .assertNext(a -> assertThat(a).isNotNull()).verifyComplete();
    }

    @Test
    void anOpaqueBearer_anywhereElse_isStillAuthenticated() {
        StepVerifier.create(converter.convert(get("/bff/admin/users", "Bearer " + OPAQUE)))
                .assertNext(a -> assertThat(a).isNotNull()).verifyComplete();
    }

    @Test
    void noAuthorizationHeader_isNoCredential() {
        StepVerifier.create(converter.convert(get("/api/v1/instance", null))).verifyComplete();
    }

    @Test
    void isJwtShapedBearer_needsThreeNonEmptySegments() {
        assertThat(SecurityConfig.isJwtShapedBearer("Bearer a.b.c")).isTrue();
        assertThat(SecurityConfig.isJwtShapedBearer("bearer a.b.c")).isTrue();
        assertThat(SecurityConfig.isJwtShapedBearer("Bearer a.b")).isFalse();
        assertThat(SecurityConfig.isJwtShapedBearer("Bearer a..c")).isFalse();
        assertThat(SecurityConfig.isJwtShapedBearer("Bearer a.b.c.d")).isFalse();
        assertThat(SecurityConfig.isJwtShapedBearer("Bearer " + OPAQUE)).isFalse();
        assertThat(SecurityConfig.isJwtShapedBearer("Basic dXNlcjpwdw==")).isTrue(); // not a bearer: standard path
    }
}

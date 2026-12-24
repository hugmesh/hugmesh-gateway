package net.hugmesh.gateway.filter;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.http.HttpHeaders;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import net.hugmesh.gateway.cache.GatewayRouteAccessService;
import net.hugmesh.gateway.cache.GatewayRouteAccessService.Decision;
import net.hugmesh.gateway.testsupport.TestIssuer;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The per-domain browser icon through the fe front door (hugmesh-generator#1587, phase 2).
 *
 * <p>admin-bff serves a domain's own icon at {@code GET /bff/public/favicon.ico} and
 * {@code GET /bff/public/apple-touch-icon.png}, picked by the request's host, and the platform
 * default for any other host. Every UI keeps its plain {@code <link rel="icon" href="/favicon.ico">},
 * so the fe gateway sends the two root paths there. The routes are declared here exactly as the
 * generator declares them on the fe gateway ({@code specs/cluster/apps/20-gateway-fe.yaml}, the
 * per-brand template and the compose lane): {@code Path=} the root file, then
 * {@code PreserveHostHeader} and {@code SetPath=} the admin-bff path.
 *
 * <p><b>Why PreserveHostHeader.</b> Spring Cloud Gateway sets {@code Host} to the upstream's
 * address, and it writes {@code X-Forwarded-Host} only when
 * {@code spring.cloud.gateway.server.webflux.trusted-proxies} is set (otherwise it installs
 * {@code RemoveXForwardedHeadersFilter}). The per-brand fe template sets no trusted proxies, so
 * without the filter admin-bff would see its own service name and every domain would get the
 * default icon. This context sets no trusted proxies either, so it is that case.
 *
 * <p>The upstream is a real HTTP server standing in for admin-bff, so what reached it is
 * observed there, not inferred from a status code.
 */
@SpringBootTest(properties = "spring.application.name=hugmesh-fe-gateway")
@AutoConfigureWebTestClient(timeout = "PT120S")
class DomainFaviconRouteSpringBootTest {

    static final String BRAND_HOST = "brandb.mesh.example";
    static final String ETAG = "\"f1c0\"";
    static final byte[] PNG = {(byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0};

    private static final TestIssuer ISSUER = new TestIssuer();
    private static final AdminBffStub ADMIN_BFF = new AdminBffStub();

    @AfterAll
    static void stop() {
        ISSUER.close();
        ADMIN_BFF.close();
    }

    // Every route key is registered here, none in @SpringBootTest properties: a list bound
    // from a higher-precedence source replaces the whole list.
    @DynamicPropertySource
    static void props(DynamicPropertyRegistry registry) {
        String r = "spring.cloud.gateway.server.webflux.routes";
        registry.add(r + "[0].id", () -> "domain-favicon");
        registry.add(r + "[0].uri", ADMIN_BFF::uri);
        registry.add(r + "[0].predicates[0]", () -> "Path=/favicon.ico");
        registry.add(r + "[0].filters[0]", () -> "PreserveHostHeader");
        registry.add(r + "[0].filters[1]", () -> "SetPath=/bff/public/favicon.ico");
        registry.add(r + "[1].id", () -> "domain-touch-icon");
        registry.add(r + "[1].uri", ADMIN_BFF::uri);
        registry.add(r + "[1].predicates[0]", () -> "Path=/apple-touch-icon.png");
        registry.add(r + "[1].filters[0]", () -> "PreserveHostHeader");
        registry.add(r + "[1].filters[1]", () -> "SetPath=/bff/public/apple-touch-icon.png");
        registry.add("spring.security.oauth2.resourceserver.jwt.issuer-uri", ISSUER::issuerUri);
        registry.add("spring.security.oauth2.resourceserver.jwt.jwk-set-uri",
                () -> ISSUER.issuerUri() + "/.well-known/jwks.json");
        registry.add("app.route-access.enabled", () -> "true");
        registry.add("app.revocation.enabled", () -> "false");
        registry.add("app.url-registry.enabled", () -> "false");
        registry.add("app.resource-access.enabled", () -> "false");
        registry.add("spring.autoconfigure.exclude", () ->
                "org.springframework.boot.cassandra.autoconfigure.CassandraAutoConfiguration,"
                        + "org.springframework.boot.data.cassandra.autoconfigure.DataCassandraAutoConfiguration,"
                        + "org.springframework.boot.data.cassandra.autoconfigure.DataCassandraReactiveAutoConfiguration");
    }

    @Autowired
    WebTestClient http;

    @Autowired
    GatewayRouteAccessService routeAccess;

    @BeforeEach
    void reset() {
        ADMIN_BFF.hits.clear();
    }

    private WebTestClient.ResponseSpec anonymousGet(String path) {
        return http.get().uri(path).header(HttpHeaders.HOST, BRAND_HOST).exchange();
    }

    @Test
    void anonymousFavicon_reachesAdminBffsPublicIcon_withTheBrowsersHost() {
        // RED without the PreserveHostHeader filter: admin-bff then sees its own address
        // (127.0.0.1:<port> here) and answers the default icon for every domain.
        anonymousGet("/favicon.ico")
                .expectStatus().isOk()
                .expectHeader().contentType("image/png")
                .expectHeader().valueEquals(HttpHeaders.ETAG, ETAG)
                .expectHeader().valueEquals("X-Content-Type-Options", "nosniff")
                .expectBody(byte[].class).isEqualTo(PNG);
        assertThat(ADMIN_BFF.hits).containsExactly("GET /bff/public/favicon.ico host=" + BRAND_HOST);
    }

    @Test
    void anonymousTouchIcon_reachesAdminBffsPublicTouchIcon_withTheBrowsersHost() {
        // RED (401, nothing forwarded) without /apple-touch-icon.png in SecurityConfig's
        // FE_SHELL_PUBLIC_GET_PATHS: a phone fetches it before anyone signs in.
        anonymousGet("/apple-touch-icon.png")
                .expectStatus().isOk()
                .expectHeader().contentType("image/png")
                .expectBody(byte[].class).isEqualTo(PNG);
        assertThat(ADMIN_BFF.hits)
                .containsExactly("GET /bff/public/apple-touch-icon.png host=" + BRAND_HOST);
    }

    @Test
    void adminBffsCacheHeaders_passThrough_soABrowserRevalidates() {
        // admin-bff answers no-cache plus an ETag, so a browser revalidates and sees a new
        // icon on its next load. The gateway's security headers must not replace that with
        // no-store, and a matching If-None-Match must come back as a body-less 304.
        anonymousGet("/favicon.ico")
                .expectStatus().isOk()
                .expectHeader().value(HttpHeaders.CACHE_CONTROL, cc -> {
                    assertThat(cc).contains("no-cache");
                    assertThat(cc).doesNotContain("no-store");
                });
        http.get().uri("/favicon.ico").header(HttpHeaders.HOST, BRAND_HOST)
                .header(HttpHeaders.IF_NONE_MATCH, ETAG).exchange()
                .expectStatus().isNotModified()
                .expectHeader().valueEquals(HttpHeaders.ETAG, ETAG)
                .expectBody().isEmpty();
    }

    @Test
    void anonymousPost_staysOnTheAuthenticatedFloor_andNeverReachesAdminBff() {
        // The shell floor is GET-only: nothing but a read of the icon is public.
        http.post().uri("/favicon.ico").header(HttpHeaders.HOST, BRAND_HOST).exchange()
                .expectStatus().isUnauthorized();
        http.post().uri("/apple-touch-icon.png").header(HttpHeaders.HOST, BRAND_HOST).exchange()
                .expectStatus().isUnauthorized();
        assertThat(ADMIN_BFF.hits).isEmpty();
    }

    @Test
    void bothIconPaths_areGovernedPublicRows_notUngovernedFallThrough() {
        // Over HTTP an ungoverned path (NO_RULE) is forwarded exactly like an allowed one,
        // so ask the route-access service the filter asks. RED when the
        // /apple-touch-icon.png row is removed from CanonicalSeed.fe().
        for (String path : List.of("/favicon.ico", "/apple-touch-icon.png")) {
            assertThat(routeAccess.decide(path, "default", List.of(), List.of()))
                    .as("anonymous %s", path).isEqualTo(Decision.ALLOW);
        }
    }

    /** A real HTTP server standing in for admin-bff's public icon endpoints. */
    static final class AdminBffStub implements AutoCloseable {
        final List<String> hits = new CopyOnWriteArrayList<>();
        private final HttpServer server;

        AdminBffStub() {
            try {
                server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            server.createContext("/", ex -> {
                hits.add(ex.getRequestMethod() + " " + ex.getRequestURI().getPath()
                        + " host=" + ex.getRequestHeaders().getFirst("Host"));
                ex.getRequestBody().readAllBytes();
                ex.getResponseHeaders().add("ETag", ETAG);
                ex.getResponseHeaders().add("Cache-Control", "no-cache, public");
                ex.getResponseHeaders().add("X-Content-Type-Options", "nosniff");
                if (ETAG.equals(ex.getRequestHeaders().getFirst("If-None-Match"))) {
                    ex.sendResponseHeaders(304, -1);
                    ex.close();
                    return;
                }
                ex.getResponseHeaders().add("Content-Type", "image/png");
                ex.sendResponseHeaders(200, PNG.length);
                ex.getResponseBody().write(PNG);
                ex.close();
            });
            server.start();
        }

        String uri() {
            return "http://127.0.0.1:" + server.getAddress().getPort();
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }
}

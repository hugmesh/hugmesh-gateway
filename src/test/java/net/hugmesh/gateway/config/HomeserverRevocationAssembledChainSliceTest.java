package net.hugmesh.gateway.config;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.WebFilter;
import reactor.core.publisher.Mono;
import net.hugmesh.gateway.cache.RevocationListService;
import net.hugmesh.gateway.cache.RevocationListService.HsToken;
import net.hugmesh.gateway.filter.HomeserverTokenRevocationFilter; // assembled into the chain under test
import net.hugmesh.gateway.security.DomainRegistry;
import net.hugmesh.gateway.testsupport.TestIssuer;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * TIER-1 ASSEMBLED-CHAIN slice for the HOMESERVER-token passthrough + revocation
 * surface — wiring the REAL {@link SecurityConfig#filterChain} (the {@code permitAll}
 * homeserver passthrough + the {@code authorizeExchange} floor + the multi-issuer
 * resource server) TOGETHER WITH the REAL {@link HomeserverTokenRevocationFilter}
 * (order 11) in front of a downstream-hit oracle, via the shared
 * {@link SecuritySliceSupport} harness.
 *
 * <p><b>Why this slice exists (the gap it closes).</b> The JWT-revocation control is
 * proven end-to-end through {@code SecurityConfig.filterChain} by
 * {@code GatewayDenyChainSliceTest}. The HS-token control on the OPAQUE-bearer
 * channel (Matrix {@code access_token} / Mastodon OAuth token) was tested ONLY in
 * isolation ({@code HomeserverTokenRevocationFilterTest}) against a bare
 * {@code MockServerWebExchange} — NEVER through the assembled chain. No existing test
 * sends an opaque (non-JWT) bearer to a {@code permitAll} homeserver path through the
 * real {@link SecurityConfig}. This slice closes that gap and, in doing so, surfaces a
 * documented behaviour (see the FINDING below) about how the resource-server bearer
 * filter treats a present-but-non-JWT bearer on a {@code permitAll} path.
 *
 * <p><b>Mutation-resistant oracle.</b> The downstream {@link DownstreamEchoController}
 * is reached ONLY if the whole chain forwards; every "reaches downstream" assertion
 * keys off {@code downstreamHits()}, and every "blocked" assertion pairs the rejected
 * status with {@code downstreamHits() == 0} — a fail-OPEN would forward and bump the
 * counter, failing loudly rather than passing vacuously.
 *
 * <p><b>★ FIXED (was a documented finding).</b> {@code SecurityConfig.HOMESERVER_PASSTHROUGH_PATHS}
 * are {@code permitAll} expressly so an opaque Matrix/Mastodon bearer is not 401'd at
 * the OAuth2 resource-server layer. Until the resource server was given
 * {@link SecurityConfig#homeserverAwareBearerConverter()} it still tried to AUTHENTICATE a
 * presented non-JWT bearer, failed, and answered {@code 401} BEFORE the authorize step and
 * BEFORE {@link HomeserverTokenRevocationFilter} — so no native client (Element, Tusky, Ivory)
 * could call a homeserver with its own token. An opaque bearer on those paths is now treated
 * as "no credential" at the resource server and adjudicated by the HS-revocation filter: a
 * brokered, unrevoked one is forwarded; an unknown one on a gated path is denied 403
 * (fail-closed); the discovery surface is forwarded whatever the header says. A JWT-shaped
 * bearer, and every bearer on every other path, is authenticated exactly as before.
 */
class HomeserverRevocationAssembledChainSliceTest extends SecuritySliceSupport {

    /** An opaque bearer the gateway has a mint record for (resolves to an HsToken). */
    private static final String BROKERED = "brokered-bearer-token";
    /** An opaque bearer the gateway has NEVER recorded a mint for. */
    private static final String NEVER_MINTED = "never-minted-bearer-token";

    private DownstreamEchoController echo;
    // Two trusted issuers so isMultiIssuer() holds and SecurityConfig takes the
    // per-issuer resolver path (the no-network decoder seam the existing slices use),
    // avoiding the single-issuer o.jwt(...) path that needs an auto-configured
    // jwtDecoder bean a slice doesn't have. The opaque homeserver bearers are never
    // JWT-decoded successfully — the issuers are pure scaffolding for the chain wiring.
    private TestIssuer brandX;
    private TestIssuer brandY;

    @BeforeEach
    void setUp() {
        echo = new DownstreamEchoController();
        brandX = new TestIssuer();
        brandY = new TestIssuer();
    }

    @AfterEach
    void tearDown() {
        brandX.close();
        brandY.close();
    }

    /** A multi-issuer registry (brandX + brandY trusted) so SecurityConfig takes the
     *  per-issuer resolver path — the production wiring for a multi-brand gateway. */
    private DomainRegistry multiIssuerRegistry() {
        String issuers = brandX.issuerUri() + "=brandx," + brandY.issuerUri() + "=brandy";
        DomainRegistry registry = new DomainRegistry(brandX.issuerUri(), issuers, "");
        assertThat(registry.isMultiIssuer())
                .as("two trusted issuers => multi-issuer mode (the resolver swap is taken)").isTrue();
        return registry;
    }

    /** A revocation service (no live Cassandra) primed with the given revoked keys and
     *  hs_tokens registry — exactly what the poll would mirror from Cassandra. */
    private static RevocationListService revocations(Set<String> revoked, Map<String, HsToken> tokens) {
        RevocationListService svc = new RevocationListService(null, true);
        svc.primeRevokedForTest(revoked);
        svc.primeHsTokensForTest(tokens);
        return svc;
    }

    /** Assemble the WebTestClient through the production chain: the REAL
     *  {@link SecurityConfig#filterChain} (permitAll homeserver passthrough +
     *  authenticated() floor + multi-issuer resource server) FIRST, then the REAL
     *  HS-revocation filter (enabled), in front of the echo controller. Uses the REAL
     *  per-issuer resolver (built exactly as {@link TenancyResourceServerConfig}
     *  contributes it). */
    private WebTestClient client(RevocationListService revocations) {
        DomainRegistry registry = multiIssuerRegistry();
        TenancyResourceServerConfig tenancy = new TenancyResourceServerConfig(registry, "", "");
        List<WebFilter> gatewayFilters = List.of(
                new HomeserverTokenRevocationFilter(revocations, /* enabled */ true));
        return sliceClientWithGatewayFilters(
                registry, provider(tenancy.tenantAuthManagerResolver()), gatewayFilters, echo);
    }

    private int downstreamHits() {
        return echo.hits.get();
    }

    // ── PUBLIC-SURFACE ALLOW — no-credential passthrough works end-to-end ───────
    // These are the clean, unambiguous positive controls: with NO Authorization
    // header the permitAll homeserver paths reach downstream through the FULL chain,
    // so the passthrough surface itself is correctly open (the design's headline).

    @Test
    void homeserverPath_noBearer_reachesDownstream_throughAssembledChain() {
        // A homeserver request with NO bearer (a client mid-discovery, or our UI
        // proxying an as-yet-unauthenticated call) is permitAll at the resource-server
        // layer, not adjudicated by the HS-revocation filter (no bearer to resolve),
        // and reaches downstream. This is the property HOMESERVER_PASSTHROUGH_PATHS
        // exists to guarantee.
        RevocationListService svc = revocations(Set.of("hs:matrix:alice"), Map.of());
        WebTestClient client = client(svc);

        client.get().uri("/_matrix/client/v3/sync")
                .exchange()
                .expectStatus().isOk();

        assertThat(downstreamHits())
                .as("a no-bearer homeserver request flows through the permitAll passthrough")
                .isEqualTo(1);
    }

    @Test
    void discoverySurface_noBearer_reachesDownstream_throughAssembledChain() {
        // The discovery exemption with NO Authorization header — the anonymous
        // first-run bootstrap case. A regression that made these paths require auth
        // (dropping them from HOMESERVER_PASSTHROUGH_PATHS) would 401 here.
        RevocationListService svc = revocations(Set.of(), Map.of());
        WebTestClient client = client(svc);

        for (String path : List.of("/_matrix/client/versions", "/.well-known/matrix/client")) {
            int before = downstreamHits();
            client.get().uri(path)
                    .exchange()
                    .expectStatus().isOk();
            assertThat(downstreamHits())
                    .as("discovery path %s reaches downstream anonymously", path)
                    .isEqualTo(before + 1);
        }
    }

    // ── ★ FINDING PIN — opaque bearer on a permitAll path is 401'd by the RS ────
    // The current ASSEMBLED-CHAIN behaviour (see the class-level FINDING): a present,
    // non-JWT bearer on a permitAll homeserver path is rejected 401 at the
    // resource-server authentication filter, BEFORE the HS-revocation filter runs and
    // BEFORE the downstream surface is reached. We PIN it (not as an endorsement, but
    // so the behaviour is visible + change-detected) and assert the request never
    // reaches downstream either way. The expected security INTENT — a revoked opaque
    // bearer is 403'd by the HS-revocation filter, an unrevoked one forwarded — is
    // proven at the filter level by HomeserverTokenRevocationFilterTest; this pin
    // documents the gap between that filter-level intent and the assembled-chain reality.

    /** The registry key: lowercase hex SHA-256 of the bearer (the filter's own helper is package-private). */
    private static String sha256(String value) {
        try {
            return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void opaqueBearer_onPermitAllHomeserverPath_reachesHsFilter_andABrokeredUnrevokedOneIsForwarded() {
        // A brokered opaque bearer the gateway has a mint record for and which is NOT revoked: the resource
        // server no longer 401s it, the HS-revocation filter resolves it and the request reaches downstream.
        RevocationListService svc = revocations(Set.of(),
                Map.of(sha256(BROKERED),
                        new HsToken("alice", "matrix", "brokered", "dev1")));
        WebTestClient client = client(svc);

        client.get().uri("/_matrix/client/v3/sync")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + BROKERED)
                .exchange()
                .expectStatus().isOk();

        assertThat(downstreamHits()).as("a brokered, unrevoked opaque bearer reaches downstream").isEqualTo(1);
    }

    @Test
    void unrecognizedOpaqueBearer_onGatedPath_isDeniedByTheHsFilter_failClosed() {
        // Not a resource-server 401 any more: the HS-revocation filter decides, and an unknown token is denied
        // (fail-closed) before the homeserver is reached.
        RevocationListService svc = revocations(Set.of(), Map.of());
        WebTestClient client = client(svc);

        client.get().uri("/api/v1/timelines/home")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + NEVER_MINTED)
                .exchange()
                .expectStatus().isForbidden();

        assertThat(downstreamHits())
                .as("an unrecognized opaque bearer never reaches downstream").isZero();
    }

    @Test
    void discoverySurface_withOpaqueBearer_isForwarded() {
        // A first-run Element/Tusky probing /_matrix/client/versions WITH a stale token in its header must still
        // get the discovery document: the discovery exemption is the HS filter's, and it is reached now.
        RevocationListService svc = revocations(Set.of(), Map.of());
        WebTestClient client = client(svc);

        client.get().uri("/_matrix/client/versions")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + NEVER_MINTED)
                .exchange()
                .expectStatus().isOk();

        assertThat(downstreamHits()).as("discovery with an opaque bearer reaches downstream").isEqualTo(1);
    }

    @Test
    void anOpaqueBearer_onANonHomeserverPath_isStill401() {
        // The change is scoped to the homeserver passthrough paths: anywhere else a non-JWT bearer is
        // authenticated as a JWT (and refused) exactly as before.
        RevocationListService svc = revocations(Set.of(), Map.of());
        WebTestClient client = client(svc);

        client.get().uri("/api/federation/anything")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + NEVER_MINTED)
                .exchange()
                .expectStatus().isUnauthorized();

        assertThat(downstreamHits()).isZero();
    }

    /**
     * The downstream homeserver surface. Reached ONLY if the full assembled chain
     * forwards; the blocked tests assert {@link #hits} stays 0. Mirrors the
     * {@code GatewayDenyChainSliceTest} oracle — here the "DB re-read" is the hit
     * counter on the homeserver passthrough paths.
     */
    @RestController
    @RequestMapping
    static class DownstreamEchoController {
        final AtomicInteger hits = new AtomicInteger(0);

        @GetMapping({
                "/_matrix/client/v3/sync",
                "/_matrix/client/versions",
                "/.well-known/matrix/client",
                "/api/v1/timelines/home",
        })
        Mono<String> getEcho() {
            hits.incrementAndGet();
            return Mono.just("REACHED");
        }
    }
}

package net.hugmesh.gateway.filter;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;

import net.hugmesh.gateway.config.BffSessionProperties;
import net.hugmesh.gateway.filter.BffSessionAuthFilter.MeResponse;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The session-introspect contract between this gateway and admin-bff (hugmesh-gateway#45).
 *
 * <p>{@link BffSessionAuthFilter} turns every opaque {@code bff_} request into a principal
 * from admin-bff's {@code GET /bff/internal/session/introspect}. The other filter tests mock
 * the WebClient at {@code bodyToMono}, so no test ever decoded the JSON admin-bff really
 * sends. This one does, from {@code contract/bff-session-introspect.json}: a byte-identical
 * copy of the same file sits in hugmesh-admin-bff-api, where
 * {@code InternalAccountIntrospectContractTest} pins it against {@code IntrospectResponse}.
 * Both tests pin the file's sha256, so changing the shape in one repo fails that repo's test
 * until the twin is updated too.
 *
 * <p>What is pinned here:
 * <ul>
 *   <li>the golden body decodes, through a real WebClient and its default codecs, into
 *       {@link MeResponse} with every field set from the JSON;</li>
 *   <li>every field the gateway reads is one admin-bff sends, and every field admin-bff sends
 *       is either read here or named as deliberately ignored ({@code issuer});</li>
 *   <li>the golden body through the real filter yields the expected authorities, and the same
 *       body with {@code status:"banned"} is refused.</li>
 * </ul>
 */
class BffSessionIntrospectContractTest {

    /** sha256 of contract/bff-session-introspect.json; the admin-bff twin pins the same value. */
    static final String GOLDEN_SHA256 =
            "20433f6bc58daa54c889cdf7656b3c8e26285ce4a874a43154b695cd8e1d214a";

    /** Fields admin-bff sends that this gateway deliberately does not read. */
    static final Set<String> SENT_NOT_READ = Set.of("issuer");

    static String golden() throws IOException {
        try (InputStream in = BffSessionIntrospectContractTest.class
                .getResourceAsStream("/contract/bff-session-introspect.json")) {
            assertThat(in).as("contract/bff-session-introspect.json on the test classpath").isNotNull();
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    static WebClient answering(String body) {
        return WebClient.builder()
                .baseUrl("http://admin-bff.test")
                .exchangeFunction(req -> Mono.just(ClientResponse.create(HttpStatus.OK)
                        .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                        .body(body)
                        .build()))
                .build();
    }

    static BffSessionAuthFilter filter(WebClient client) {
        BffSessionProperties props = new BffSessionProperties();
        props.setEnabled(true);
        props.setTimeoutMs(2000);
        return new BffSessionAuthFilter(client, props);
    }

    @Test
    void goldenFileIsTheOneBothReposPin() throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(golden().getBytes(StandardCharsets.UTF_8));
        assertThat(HexFormat.of().formatHex(digest))
                .as("contract/bff-session-introspect.json changed: change the copy in "
                        + "hugmesh-admin-bff-api the same way, then update GOLDEN_SHA256 in both repos")
                .isEqualTo(GOLDEN_SHA256);
    }

    @Test
    void goldenBodyDecodesIntoMeResponseThroughARealWebClient() throws Exception {
        MeResponse me = answering(golden()).get().uri("/bff/internal/session/introspect")
                .retrieve().bodyToMono(MeResponse.class).block();

        assertThat(me).isNotNull();
        assertThat(me.id()).isEqualTo("casdoor:alice@example.test");
        assertThat(me.provider()).isEqualTo("casdoor");
        assertThat(me.roles()).containsExactly("user", "mod");
        assertThat(me.registrationComplete()).isTrue();
        assertThat(me.status()).isEqualTo("active");
        assertThat(me.mfaSatisfied()).isTrue();
        assertThat(me.casdoorSub()).isEqualTo("2f3a9c1e-7b4d-4e08-9a21-5c6d7e8f9a0b");
    }

    @Test
    void everyFieldReadIsSentAndEveryFieldSentIsReadOrNamed() throws Exception {
        Set<String> read = Arrays.stream(MeResponse.class.getRecordComponents())
                .map(c -> c.getName()).collect(Collectors.toCollection(TreeSet::new));
        JsonNode body = JsonMapper.builder().build().readTree(golden());
        Set<String> sent = new TreeSet<>(body.propertyNames());

        assertThat(sent).as("fields the gateway reads that admin-bff does not send")
                .containsAll(read);
        Set<String> unread = new TreeSet<>(sent);
        unread.removeAll(read);
        assertThat(unread).as("fields admin-bff sends that the gateway neither reads nor names "
                        + "in SENT_NOT_READ")
                .isEqualTo(new TreeSet<>(SENT_NOT_READ));
    }

    @Test
    void goldenBodyThroughTheFilterYieldsItsAuthorities() throws Exception {
        AtomicReference<Authentication> auth = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/dashboard")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer bff_contract").build());

        StepVerifier.create(filter(answering(golden())).filter(exchange, ex ->
                        ReactiveSecurityContextHolder.getContext()
                                .map(SecurityContext::getAuthentication)
                                .doOnNext(auth::set).then()))
                .verifyComplete();

        assertThat(auth.get()).isNotNull();
        assertThat(auth.get().getName()).isEqualTo("casdoor:alice@example.test");
        List<String> authorities = auth.get().getAuthorities().stream()
                .map(a -> a.getAuthority()).toList();
        assertThat(authorities).contains("ROLE_USER", "ROLE_MOD", "MFA_SATISFIED");
    }

    @Test
    void theSameBodyMarkedBannedIsRefused() throws Exception {
        String banned = golden().replace("\"status\": \"active\"", "\"status\": \"banned\"");
        assertThat(banned).contains("\"status\": \"banned\"");
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/dashboard")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer bff_contract").build());

        StepVerifier.create(filter(answering(banned)).filter(exchange, ex -> Mono.empty()))
                .verifyComplete();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }
}

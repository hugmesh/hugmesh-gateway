package net.hugmesh.gateway.config;

import net.hugmesh.gateway.security.DomainRegistry;
import net.hugmesh.gateway.security.Roles;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Contract test that pins the gateway's own copies of {@code CasdoorAuthorities},
 * {@code DomainRegistry} and the MFA part of {@code Roles} to the
 * {@code hugmesh-commons} versions this gateway depends on
 * (hugmesh/hugmesh-commons#13).
 *
 * <p>The gateway keeps these copies on purpose (see the {@code pom.xml} comment:
 * its {@code Roles} and {@code DomainRegistry} carry methods commons lacks). That
 * makes drift invisible to both test suites: each copy's own tests pass while the
 * two stop agreeing. This test feeds the SAME inputs to both implementations and
 * fails on the first difference, so a change to either side, or a commons version
 * bump in {@code pom.xml}, shows up here.
 *
 * <p>What is compared is only the surface both sides share:
 * <ul>
 *   <li>{@code CasdoorAuthorities.authorities(jwt, registry, mfa, now)}: the exact
 *       authority list, in order, for the same token, registry config, MFA config
 *       and clock.</li>
 *   <li>{@code DomainRegistry}: {@code domainOf}, {@code isTrusted},
 *       {@code trustedIssuers} and {@code isMultiIssuer} for the same
 *       {@code issuer-uri} and {@code app.tenancy.issuers} values.</li>
 *   <li>{@code Roles.isMfaSatisfied(jwt, now, window)}.</li>
 * </ul>
 *
 * <p>Known, intended differences that are NOT compared: the gateway's
 * {@code DomainRegistry} host map ({@code domainForHost}, {@code app.tenancy.hosts},
 * the hosts file) and commons' {@code knownDomains}/{@code isKnownDomain}; and a
 * {@code null} registry, which commons maps to {@code DOMAIN_default} while the
 * gateway always passes a Spring-built registry.
 */
class CommonsParityContractTest {

    private static final long NOW = 1_766_000_000_000L;
    private static final long WINDOW = 600_000L;

    /** Registry configs as (issuer-uri, app.tenancy.issuers). */
    private static final List<String[]> REGISTRY_CONFIGS = List.of(
            new String[] {"", ""},
            new String[] {"http://casdoor:8000", ""},
            new String[] {"http://casdoor:8000/", ""},
            new String[] {"  https://id.brandx.tld/ ", ""},
            new String[] {"", "https://id.brandx.tld=brandx"},
            new String[] {"http://casdoor:8000",
                    "https://id.brandx.tld=brandx,https://id.brandy.tld/=Brand Y!"},
            new String[] {"", " https://a.tld = A , =nodomain, https://b.tld=, junk ,https://c.tld/=c_c"},
            new String[] {"https://id.brandx.tld", "https://id.brandx.tld=brandx,https://id.brandx.tld=other"});

    /** Issuers looked up against every registry config. */
    private static final List<String> ISSUERS = new ArrayList<>(List.of(
            "", " ", "http://casdoor:8000", "http://casdoor:8000/", "https://id.brandx.tld",
            "https://id.brandx.tld/", " https://id.brandx.tld ", "https://id.brandy.tld",
            "https://a.tld", "https://b.tld", "https://c.tld", "https://evil.tld",
            "HTTPS://ID.BRANDX.TLD"));

    private static final List<CasdoorAuthorities.MfaConfig> GATEWAY_MFA = List.of(
            CasdoorAuthorities.MfaConfig.DISABLED,
            new CasdoorAuthorities.MfaConfig(true, WINDOW),
            new CasdoorAuthorities.MfaConfig(true, 0L));

    private static net.hugmesh.commons.security.CasdoorAuthorities.MfaConfig commonsMfa(
            CasdoorAuthorities.MfaConfig m) {
        return new net.hugmesh.commons.security.CasdoorAuthorities.MfaConfig(
                m.enabled(), m.freshnessWindowMillis());
    }

    private static DomainRegistry gatewayRegistry(String[] cfg) {
        return new DomainRegistry(cfg[0], cfg[1], "");
    }

    private static net.hugmesh.commons.security.DomainRegistry commonsRegistry(String[] cfg) {
        return new net.hugmesh.commons.security.DomainRegistry(cfg[0], cfg[1]);
    }

    private static Jwt jwt(String issuer, Map<String, Object> claims) {
        var b = Jwt.withTokenValue("test")
                .header("alg", "none")
                .issuedAt(Instant.ofEpochMilli(NOW - 1_000))
                .expiresAt(Instant.ofEpochMilli(NOW + 60_000))
                .subject("u1");
        if (issuer != null) {
            b.issuer(issuer);
        }
        if (!claims.isEmpty()) {
            b.claims(c -> c.putAll(claims));
        }
        return b.build();
    }

    private static List<String> names(List<GrantedAuthority> a) {
        return a.stream().map(GrantedAuthority::getAuthority).toList();
    }

    // ── Claim shapes ───────────────────────────────────────────────────────────

    /** Hand-picked tokens covering each branch of the mapping. */
    private static List<Map<String, Object>> handPickedClaims() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(Map.of());
        out.add(Map.of("roles", List.of("admin", "player")));
        out.add(Map.of("roles", List.of("ROLE_ADMIN", "role_forum", " Role_Wiki ", "ROLE_", "ROLE_  ")));
        out.add(Map.of("roles", List.of("DOMAIN_brandy", "ROLE_DOMAIN_brandy", "MFA_SATISFIED")));
        out.add(Map.of("roles", List.of(
                Map.of("name", "admin", "displayName", "Admin"),
                Map.of("name", " "),
                Map.of("displayName", "no name"),
                Map.of("name", 42))));
        out.add(Map.of("roles", List.of("", "  ", "x")));
        out.add(Map.of("roles", "admin"));
        out.add(Map.of("roles", List.of(7, true)));
        out.add(Map.of("permissions", List.of("read:reports", " write:reports ", "", "  ")));
        out.add(Map.of("permissions", List.of(
                "ROLE_SUPERADMIN", "role_superadmin", " DOMAIN_brandy", "domain_x",
                "MFA_SATISFIED", "mfa_satisfied_extra", "MFA", "ROLE", "DOMAIN")));
        out.add(Map.of("permissions", List.of(12, false)));
        out.add(Map.of("permissions", "read:reports"));
        out.add(Map.of("isAdmin", true));
        out.add(Map.of("isAdmin", false));
        out.add(Map.of("isAdmin", "true"));
        out.add(Map.of("roles", List.of("admin"), "permissions", List.of("p1"), "isAdmin", true));
        out.add(Map.of("owner", "brandy", "org", "brandy", "domain", "brandy"));
        for (Object ts : List.of(NOW, NOW - 1, NOW - WINDOW, NOW - WINDOW - 1, NOW + 1,
                0L, -5L, Long.toString(NOW - 10), " " + (NOW - 10) + " ", "", "soon",
                (double) (NOW - 10), (int) 5)) {
            out.add(Map.of("mfa_satisfied_at", ts));
            out.add(Map.of("mfa_satisfied_at", ts, "roles", List.of("admin"),
                    "permissions", List.of("MFA_SATISFIED")));
        }
        return out;
    }

    private static final String[] FRAGMENTS = {
            "ROLE_", "role_", "Role_", "ROLE", "DOMAIN_", "domain_", "MFA_SATISFIED", "mfa_",
            "admin", "forum", "x", "_", " ", "  ", "-", ":", "ß", "ı", "İ", "é", "ǆ", ""};

    private static String randomName(Random r) {
        int parts = 1 + r.nextInt(4);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < parts; i++) {
            sb.append(FRAGMENTS[r.nextInt(FRAGMENTS.length)]);
        }
        return sb.toString();
    }

    /** Generated tokens from a fixed seed, so a failure always reproduces. */
    private static List<Map<String, Object>> generatedClaims() {
        Random r = new Random(13L);
        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = 0; i < 400; i++) {
            Map<String, Object> claims = new LinkedHashMap<>();
            List<Object> roles = new ArrayList<>();
            int n = r.nextInt(4);
            for (int j = 0; j < n; j++) {
                String name = randomName(r);
                roles.add(r.nextInt(4) == 0 ? Map.of("name", name) : name);
            }
            if (!roles.isEmpty()) claims.put("roles", roles);
            List<Object> perms = new ArrayList<>();
            n = r.nextInt(4);
            for (int j = 0; j < n; j++) perms.add(randomName(r));
            if (!perms.isEmpty()) claims.put("permissions", perms);
            if (r.nextInt(5) == 0) claims.put("isAdmin", r.nextBoolean());
            if (r.nextInt(3) == 0) claims.put("mfa_satisfied_at", NOW - (r.nextInt(3) - 1) * (long) r.nextInt(2 * (int) WINDOW));
            out.add(claims);
        }
        return out;
    }

    // ── Tests ──────────────────────────────────────────────────────────────────

    @Test
    void domainRegistry_sharedMethods_matchCommons() {
        for (String[] cfg : REGISTRY_CONFIGS) {
            DomainRegistry gw = gatewayRegistry(cfg);
            var cm = commonsRegistry(cfg);
            String where = "issuer-uri='" + cfg[0] + "', app.tenancy.issuers='" + cfg[1] + "'";
            assertThat(gw.trustedIssuers()).as("trustedIssuers for " + where)
                    .containsExactlyElementsOf(cm.trustedIssuers());
            assertThat(gw.isMultiIssuer()).as("isMultiIssuer for " + where)
                    .isEqualTo(cm.isMultiIssuer());
            List<String> issuers = new ArrayList<>(ISSUERS);
            issuers.add(null);
            issuers.addAll(cm.trustedIssuers());
            for (String iss : issuers) {
                assertThat(gw.domainOf(iss)).as("domainOf('" + iss + "') for " + where)
                        .isEqualTo(cm.domainOf(iss));
                assertThat(gw.isTrusted(iss)).as("isTrusted('" + iss + "') for " + where)
                        .isEqualTo(cm.isTrusted(iss));
            }
        }
        assertThat(DomainRegistry.DEFAULT_DOMAIN)
                .isEqualTo(net.hugmesh.commons.security.DomainRegistry.DEFAULT_DOMAIN);
    }

    @Test
    void casdoorAuthorities_handPickedTokens_matchCommons() {
        assertParity(handPickedClaims());
    }

    @Test
    void casdoorAuthorities_generatedTokens_matchCommons() {
        assertParity(generatedClaims());
    }

    @Test
    void roles_mfaSatisfied_matchesCommons() {
        for (Map<String, Object> claims : handPickedClaims()) {
            Jwt t = jwt("http://casdoor:8000", claims);
            for (long window : new long[] {0L, 1L, WINDOW}) {
                assertThat(Roles.isMfaSatisfied(t, NOW, window))
                        .as("isMfaSatisfied(window=" + window + ") for " + claims)
                        .isEqualTo(net.hugmesh.commons.security.Roles.isMfaSatisfied(t, NOW, window));
            }
        }
        assertThat(Roles.isMfaSatisfied(null, NOW, WINDOW))
                .isEqualTo(net.hugmesh.commons.security.Roles.isMfaSatisfied(null, NOW, WINDOW));
        assertThat(Roles.MFA_SATISFIED_AT_CLAIM)
                .isEqualTo(net.hugmesh.commons.security.Roles.MFA_SATISFIED_AT_CLAIM);
        assertThat(Roles.MFA_SATISFIED)
                .isEqualTo(net.hugmesh.commons.security.Roles.MFA_SATISFIED);
    }

    /** Guards the test itself: the shapes above must reach every branch, or a
     *  divergence in an unreached branch would pass unnoticed. */
    @Test
    void handPickedTokens_reachEveryKindOfAuthority() {
        DomainRegistry reg = gatewayRegistry(REGISTRY_CONFIGS.get(5));
        List<String> seen = new ArrayList<>();
        for (Map<String, Object> claims : handPickedClaims()) {
            seen.addAll(names(CasdoorAuthorities.authorities(
                    jwt("https://id.brandx.tld", claims), reg,
                    new CasdoorAuthorities.MfaConfig(true, WINDOW), NOW)));
        }
        assertThat(seen).contains("ROLE_USER", "ROLE_ADMIN", "ROLE_FORUM", "ROLE_DOMAIN_BRANDY",
                "read:reports", "write:reports", Roles.MFA_SATISFIED, "DOMAIN_brandx");
    }

    private static void assertParity(List<Map<String, Object>> tokens) {
        for (String[] cfg : REGISTRY_CONFIGS) {
            DomainRegistry gwReg = gatewayRegistry(cfg);
            var cmReg = commonsRegistry(cfg);
            List<String> issuers = new ArrayList<>(ISSUERS);
            issuers.add(null);
            for (String iss : issuers) {
                for (Map<String, Object> claims : tokens) {
                    Jwt t = jwt(iss == null || iss.isBlank() ? null : iss.trim(), claims);
                    for (CasdoorAuthorities.MfaConfig mfa : GATEWAY_MFA) {
                        List<String> gw = names(CasdoorAuthorities.authorities(t, gwReg, mfa, NOW));
                        List<String> cm = names(net.hugmesh.commons.security.CasdoorAuthorities
                                .authorities(t, cmReg, commonsMfa(mfa), NOW));
                        assertThat(gw)
                                .as("authorities for claims=%s iss=%s mfa=%s issuer-uri='%s' issuers='%s'",
                                        claims, iss, mfa, cfg[0], cfg[1])
                                .containsExactlyElementsOf(cm);
                    }
                }
            }
        }
    }
}

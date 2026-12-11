package net.hugmesh.gateway.cache;

import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * hugmesh-gateway#70: a {@code subject:} cut-off rejects only tokens issued before it. Without this
 * every revoke locked the person out for the key's whole 168 h TTL, including a token from signing
 * in again. Driven against the real service on the in-memory LWT table.
 */
class RevocationIatTest {

    private static final long CUTOFF = 604_800L;
    private static final long GRANT = 3_600L;

    private final FakeRevocationsCassandra db = new FakeRevocationsCassandra();

    private RevocationListService svc() {
        return new RevocationListService(db.template(), true);
    }

    private static void ok(Mono<Void> write) {
        StepVerifier.create(write).verifyComplete();
    }

    private Instant revokedAt(String key) {
        return db.row(key).revokedAt();
    }

    @Test
    void aTokenIssuedBeforeTheRevokeIsRejected() {
        var svc = svc();
        ok(svc.revoke("subject:carol", "role-revoke", CUTOFF));
        Instant before = revokedAt("subject:carol").minusSeconds(30);
        assertThat(svc.isRevokedFor("subject:carol", before)).isTrue();
    }

    @Test
    void revokeThenReLogin_aTokenIssuedAfterPasses() {
        var svc = svc();
        ok(svc.revoke("subject:carol", "role-revoke", CUTOFF));
        Instant after = revokedAt("subject:carol").plusSeconds(5);
        assertThat(svc.isRevokedFor("subject:carol", after)).isFalse();
        assertThat(svc.isRevoked("subject:carol")).as("the key itself still stands").isTrue();
    }

    @Test
    void aTokenWithNoIssuedAtIsRejected_failClosed() {
        var svc = svc();
        ok(svc.revoke("subject:carol", "role-revoke", CUTOFF));
        assertThat(svc.isRevokedFor("subject:carol", null)).isTrue();
    }

    @Test
    void boundary_theSecondOfTheRevokeIsRefused_theNextSecondPasses() {
        var svc = svc();
        ok(svc.revoke("subject:carol", "role-revoke", CUTOFF));
        Instant secondOfRevoke = revokedAt("subject:carol").truncatedTo(ChronoUnit.SECONDS);
        assertThat(svc.isRevokedFor("subject:carol", secondOfRevoke)).as("iat in the same second").isTrue();
        assertThat(svc.isRevokedFor("subject:carol", secondOfRevoke.minusSeconds(1))).as("one second earlier").isTrue();
        assertThat(svc.isRevokedFor("subject:carol", secondOfRevoke.plusSeconds(1))).as("next second").isFalse();
    }

    @Test
    void aKeyThatIsNotRevokedNeverRejects() {
        assertThat(svc().isRevokedFor("subject:nobody", Instant.now())).isFalse();
        assertThat(svc().isRevokedFor("subject:nobody", null)).isFalse();
    }

    @Test
    void aSecondShorterWrite_doesNotMoveRevokedAtForward() {
        var svc = svc();
        ok(svc.revoke("subject:erin", "account-disable", CUTOFF));
        Instant first = revokedAt("subject:erin");
        ok(svc.revoke("subject:erin", "role-grant", GRANT));            // a shorter write keeps the row
        assertThat(revokedAt("subject:erin")).isEqualTo(first);
        // a token issued between the two writes must still pass: revoked_at did not move to the grant
        Instant between = first.plusSeconds(3);
        assertThat(svc.isRevokedFor("subject:erin", between)).isFalse();
    }

    @Test
    void aLongerWriteMovesRevokedAt_soTokensIssuedBeforeItAreRefused() {
        var svc = svc();
        ok(svc.revoke("subject:frank", "role-grant", GRANT));
        Instant first = revokedAt("subject:frank");
        ok(svc.revoke("subject:frank", "role-revoke", CUTOFF));
        Instant second = revokedAt("subject:frank");
        assertThat(second).isAfterOrEqualTo(first);
        assertThat(svc.isRevokedFor("subject:frank", second.minusSeconds(10))).isTrue();
        assertThat(svc.isRevokedFor("subject:frank", second.plusSeconds(10))).isFalse();
    }

    @Test
    void aRefreshReloadsRevokedAt_fromTheTable() {
        var first = svc();
        ok(first.revoke("subject:gina", "role-revoke", CUTOFF));
        Instant at = revokedAt("subject:gina");
        var other = svc();                       // another pod: nothing local, learns it from the poll
        StepVerifier.create(other.refreshForTest()).verifyComplete();
        assertThat(other.isRevokedFor("subject:gina", at.minusSeconds(10))).isTrue();
        assertThat(other.isRevokedFor("subject:gina", at.plusSeconds(10))).isFalse();
    }

    @Test
    void aRowWithNoRevokedAt_rejectsEveryToken_asBefore() {
        var svc = svc();
        svc.primeRevokedForTest(java.util.Set.of("subject:old"));
        assertThat(svc.isRevokedFor("subject:old", Instant.now().plusSeconds(3600))).isTrue();
    }
}

package net.hugmesh.gateway.cache;

import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The service writer a revocation row records (admin-bff#45, decision 45b): stored on
 * the first write, kept through any later extension, mirrored by the poll, and dropped
 * with the key. Driven against the in-memory table with Cassandra's
 * lightweight-transaction semantics ({@link FakeRevocationsCassandra}).
 */
class RevocationServiceWriterTest {

    private static final long CUTOFF = 604_800L;
    private static final long LONGER = 1_209_600L;

    private final FakeRevocationsCassandra db = new FakeRevocationsCassandra();

    private RevocationListService svc() {
        return new RevocationListService(db.template(), true);
    }

    private static void ok(Mono<Void> write) {
        StepVerifier.create(write).verifyComplete();
    }

    @Test
    void aServiceWriteRecordsItsWriter() {
        var svc = svc();
        ok(svc.revoke("subject:ann", "suspended", CUTOFF, "brandx", "admin-bff-brandx"));

        assertThat(db.row("subject:ann").writtenBy()).isEqualTo("admin-bff-brandx");
        assertThat(svc.writerOfKey("subject:ann")).isEqualTo("admin-bff-brandx");
    }

    @Test
    void aHandWriteRecordsNoWriter() {
        var svc = svc();
        ok(svc.revoke("subject:ben", "manual", CUTOFF, "brandx"));

        assertThat(db.row("subject:ben").writtenBy()).isNull();
        assertThat(svc.writerOfKey("subject:ben")).isNull();
    }

    @Test
    void aLongerHandWriteKeepsTheServiceWriter() {
        var svc = svc();
        ok(svc.revoke("subject:cat", "suspended", CUTOFF, "brandx", "admin-bff-brandx"));

        // An admin extends it by hand: the expiry moves, the stamp stays, so the
        // extension cannot turn the key into one any admin may clear.
        ok(svc.revoke("subject:cat", "manual", LONGER, "brandx", null));

        var row = db.row("subject:cat");
        assertThat(row.ttl()).isEqualTo((int) LONGER);
        assertThat(row.writtenBy()).isEqualTo("admin-bff-brandx");
        assertThat(svc.writerOfKey("subject:cat")).isEqualTo("admin-bff-brandx");
    }

    @Test
    void aShorterWriteKeepsTheStoredRowAndItsWriter() {
        var svc = svc();
        ok(svc.revoke("subject:dan", "suspended", CUTOFF, "brandx", "admin-bff-brandx"));
        ok(svc.revoke("subject:dan", "manual", 60, "brandx", null));

        assertThat(db.row("subject:dan").writtenBy()).isEqualTo("admin-bff-brandx");
        assertThat(svc.writerOfKey("subject:dan")).isEqualTo("admin-bff-brandx");
    }

    @Test
    void thePollMirrorsTheWriterOnAnotherPod() {
        ok(svc().revoke("subject:eve", "suspended", CUTOFF, "brandx", "admin-bff-brandx"));

        var otherPod = svc();
        assertThat(otherPod.writerOfKey("subject:eve")).isNull();
        StepVerifier.create(otherPod.refreshForTest()).verifyComplete();
        assertThat(otherPod.writerOfKey("subject:eve")).isEqualTo("admin-bff-brandx");
    }

    @Test
    void clearingTheKeyDropsItsWriter() {
        var svc = svc();
        ok(svc.revoke("subject:fay", "suspended", CUTOFF, "brandx", "admin-bff-brandx"));
        ok(svc.clear("subject:fay"));

        assertThat(db.row("subject:fay")).isNull();
        assertThat(svc.writerOfKey("subject:fay")).isNull();
    }
}

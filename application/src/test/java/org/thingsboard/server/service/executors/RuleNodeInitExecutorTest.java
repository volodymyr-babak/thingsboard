// SPDX-FileCopyrightText: Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: BUSL-1.1
package org.thingsboard.server.service.executors;

import com.google.common.util.concurrent.Futures;
import com.google.common.util.concurrent.ListenableFuture;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.thingsboard.server.common.data.id.TenantId;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/**
 * blocking rule node init steps run on virtual threads, within per-tenant and per-server limits, and can be cancelled.
 */
class RuleNodeInitExecutorTest {

    private static final TenantId TENANT_A = TenantId.fromUUID(UUID.fromString("0f1e2d3c-4b5a-4968-8778-695a4b3c2d1e"));
    private static final TenantId TENANT_B = TenantId.fromUUID(UUID.fromString("a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"));

    private RuleNodeInitExecutor executor;
    private final CountDownLatch release = new CountDownLatch(1); // blocked steps wait for it, like a hanging connect

    @AfterEach
    void tearDown() {
        release.countDown();
        executor.stop();
    }

    @Test
    void runsTheStepOnAVirtualThreadAndReturnsItsResult() throws Exception {
        executor = new RuleNodeInitExecutor(4, 4, 60_000);

        ListenableFuture<String> result = executor.submit(TENANT_A, () ->
                Thread.currentThread().isVirtual() ? "virtual" : "platform", value -> {});

        assertThat(result.get(5, TimeUnit.SECONDS)).isEqualTo("virtual");
    }

    @Test
    void stepFailureIsPassedThrough() {
        executor = new RuleNodeInitExecutor(4, 4, 60_000);

        ListenableFuture<String> result = executor.submit(TENANT_A, () -> {
            throw new IllegalStateException("Connection refused");
        }, value -> {});

        assertThatThrownBy(() -> result.get(5, TimeUnit.SECONDS))
                .isInstanceOf(ExecutionException.class)
                .cause().hasMessage("Connection refused");
    }

    @Test
    void tenantOverItsLimitWaitsWithoutBlockingOtherTenants() throws Exception {
        executor = new RuleNodeInitExecutor(10, 2, 60_000);
        AtomicInteger running = new AtomicInteger();

        for (int i = 0; i < 3; i++) {
            executor.submit(TENANT_A, () -> blockedStep(running), value -> {});
        }
        await().atMost(5, TimeUnit.SECONDS).until(() -> running.get() == 2);

        // tenant A's third step waits for a permit, while tenant B is not held up
        assertThat(executor.submit(TENANT_B, () -> "ok", value -> {}).get(5, TimeUnit.SECONDS)).isEqualTo("ok");
        assertThat(running.get()).isEqualTo(2);

        release.countDown();
        await().atMost(5, TimeUnit.SECONDS).until(() -> running.get() == 0);
    }

    @Test
    void serverLimitHoldsAcrossTenants() throws Exception {
        executor = new RuleNodeInitExecutor(2, 2, 60_000);
        AtomicInteger running = new AtomicInteger();

        executor.submit(TENANT_A, () -> blockedStep(running), value -> {});
        executor.submit(TENANT_A, () -> blockedStep(running), value -> {});
        await().atMost(5, TimeUnit.SECONDS).until(() -> running.get() == 2);

        ListenableFuture<String> otherTenant = executor.submit(TENANT_B, () -> "ok", value -> {});
        Thread.sleep(200);
        assertThat(otherTenant.isDone()).isFalse(); // all server permits are taken

        release.countDown();
        assertThat(otherTenant.get(5, TimeUnit.SECONDS)).isEqualTo("ok");
    }

    @Test
    void cancellingInterruptsTheRunningStepAndFreesItsPermits() throws Exception {
        executor = new RuleNodeInitExecutor(1, 1, 60_000);
        AtomicBoolean interrupted = new AtomicBoolean();
        CountDownLatch started = new CountDownLatch(1);

        ListenableFuture<String> hanging = executor.submit(TENANT_A, () -> {
            started.countDown();
            try {
                release.await();
            } catch (InterruptedException e) {
                interrupted.set(true);
                throw e;
            }
            return "connected";
        }, value -> {});
        assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();

        hanging.cancel(false); // the framework cancels without interrupting; the executor interrupts the step itself

        await().atMost(5, TimeUnit.SECONDS).untilTrue(interrupted);
        // the only server and tenant permits are free again
        assertThat(executor.submit(TENANT_A, () -> "next", value -> {}).get(5, TimeUnit.SECONDS)).isEqualTo("next");
    }

    @Test
    void cancellingAWaitingStepMeansItNeverRuns() throws Exception {
        executor = new RuleNodeInitExecutor(10, 1, 60_000);
        AtomicInteger running = new AtomicInteger();
        AtomicBoolean secondRan = new AtomicBoolean();

        executor.submit(TENANT_A, () -> blockedStep(running), value -> {});
        await().atMost(5, TimeUnit.SECONDS).until(() -> running.get() == 1);
        ListenableFuture<String> waiting = executor.submit(TENANT_A, () -> {
            secondRan.set(true);
            return "late";
        }, value -> {});

        waiting.cancel(false);
        release.countDown();

        await().atMost(5, TimeUnit.SECONDS).until(() -> running.get() == 0);
        Thread.sleep(200);
        assertThat(secondRan).isFalse();
    }

    @Test
    void resultOfAStepThatCompletesAfterACancelIsDiscarded() throws Exception {
        executor = new RuleNodeInitExecutor(4, 4, 60_000);
        List<String> discarded = new CopyOnWriteArrayList<>();
        CountDownLatch started = new CountDownLatch(1);

        ListenableFuture<String> result = executor.submit(TENANT_A, () -> {
            started.countDown();
            awaitIgnoringInterrupts(release); // e.g. a client that doesn't react to interrupts
            return "connection";
        }, discarded::add);
        assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();

        result.cancel(false);
        release.countDown();

        await().atMost(5, TimeUnit.SECONDS).until(() -> discarded.contains("connection"));
    }

    @Test
    void stepWaitsInLineForItsTenantsSlotAndRunsWhenOneFrees() throws Exception {
        executor = new RuleNodeInitExecutor(10, 1, 60_000);
        executor.submit(TENANT_A, () -> blockedStep(new AtomicInteger()), value -> {});
        await().atMost(5, TimeUnit.SECONDS).until(() -> executor.tenantPermits(TENANT_A).availablePermits() == 0); // the blocked step holds the slot

        ListenableFuture<String> waiting = executor.submit(TENANT_A, () -> "late", value -> {});

        // no fixed wait limit: the step keeps its place in line (the rule node's init timeout bounds the start)
        await().atMost(5, TimeUnit.SECONDS).until(() -> executor.tenantPermits(TENANT_A).getQueueLength() == 1);
        assertThat(waiting.isDone()).isFalse();
        release.countDown();
        assertThat(waiting.get(5, TimeUnit.SECONDS)).isEqualTo("late");
    }

    @Test
    void stepWaitsInLineForAServerSlotAndRunsWhenOneFrees() throws Exception {
        executor = new RuleNodeInitExecutor(1, 1, 60_000);
        executor.submit(TENANT_A, () -> blockedStep(new AtomicInteger()), value -> {});
        await().atMost(5, TimeUnit.SECONDS).until(() -> executor.serverPermits().availablePermits() == 0); // the blocked step holds the slot

        ListenableFuture<String> otherTenant = executor.submit(TENANT_B, () -> "late", value -> {});

        await().atMost(5, TimeUnit.SECONDS).until(() -> executor.serverPermits().getQueueLength() == 1);
        assertThat(otherTenant.isDone()).isFalse();
        release.countDown();
        assertThat(otherTenant.get(5, TimeUnit.SECONDS)).isEqualTo("late");
    }

    @Test
    void withoutAnInitTimeoutAStepWaitsForItsSlotWithoutLimitAndLeavesTheLineWhenCancelled() throws Exception {
        executor = new RuleNodeInitExecutor(10, 1, 0); // init_timeout_ms: 0 disables the limit
        executor.submit(TENANT_A, () -> blockedStep(new AtomicInteger()), value -> {});
        Semaphore tenant = executor.tenantPermits(TENANT_A);
        await().atMost(5, TimeUnit.SECONDS).until(() -> tenant.availablePermits() == 0); // the blocked step holds the slot

        ListenableFuture<String> cancelled = executor.submit(TENANT_A, () -> "never", value -> {});
        ListenableFuture<String> waiting = executor.submit(TENANT_A, () -> "late", value -> {});
        await().atMost(5, TimeUnit.SECONDS).until(() -> tenant.getQueueLength() == 2);

        cancelled.cancel(false); // interrupts its wait
        await().atMost(5, TimeUnit.SECONDS).until(() -> tenant.getQueueLength() == 1);

        release.countDown();
        assertThat(waiting.get(5, TimeUnit.SECONDS)).isEqualTo("late");
        // the tenant's only permit is back: the cancelled step took nothing
        await().atMost(5, TimeUnit.SECONDS).until(() -> tenant.availablePermits() == 1);
    }

    @Test
    void stepThatWaitsForItsTenantsSlotUntilTheInitTimeoutFailsWithAClearError() {
        executor = new RuleNodeInitExecutor(10, 1, 200);
        executor.submit(TENANT_A, () -> blockedStep(new AtomicInteger()), value -> {});

        ListenableFuture<String> waiting = executor.submit(TENANT_A, () -> "late", value -> {});

        assertThatThrownBy(() -> waiting.get(5, TimeUnit.SECONDS))
                .isInstanceOf(ExecutionException.class)
                .cause().isInstanceOf(TimeoutException.class)
                .hasMessageStartingWith("Waited 0 s for a rule node init slot: this tenant's limit");
    }

    @Test
    void stepThatWaitsForAServerSlotUntilTheInitTimeoutFailsWithAClearErrorAndFreesItsTenantSlot() throws Exception {
        executor = new RuleNodeInitExecutor(1, 1, 200);
        executor.submit(TENANT_A, () -> blockedStep(new AtomicInteger()), value -> {});

        ListenableFuture<String> otherTenant = executor.submit(TENANT_B, () -> "late", value -> {});

        assertThatThrownBy(() -> otherTenant.get(5, TimeUnit.SECONDS))
                .isInstanceOf(ExecutionException.class)
                .cause().isInstanceOf(TimeoutException.class)
                .hasMessageStartingWith("Waited 0 s for a rule node init slot: this server's limit");
        release.countDown();
        // tenant B's slot was given back: its next step runs
        assertThat(executor.submit(TENANT_B, () -> "ok", value -> {}).get(5, TimeUnit.SECONDS)).isEqualTo("ok");
    }

    @Test
    void cancellingAStepWaitingForAServerSlotFreesItsTenantSlot() throws Exception {
        executor = new RuleNodeInitExecutor(1, 1, 60_000);
        executor.submit(TENANT_A, () -> blockedStep(new AtomicInteger()), value -> {}); // holds the only server slot

        ListenableFuture<String> cancelled = executor.submit(TENANT_B, () -> "never", value -> {});
        Thread.sleep(200); // lets it take tenant B's only slot and wait for the server slot
        cancelled.cancel(false);

        ListenableFuture<String> next = executor.submit(TENANT_B, () -> "ok", value -> {});
        release.countDown();
        // a leaked tenant B slot would keep this one waiting
        assertThat(next.get(5, TimeUnit.SECONDS)).isEqualTo("ok");
    }

    @Test
    void stepWaitingForItsTenantsSlotIsNotOvertakenByAStepThatArrivesLater() throws Exception {
        executor = new RuleNodeInitExecutor(10, 1, 60_000);
        Semaphore tenant = executor.tenantPermits(TENANT_A);
        tenant.acquire(); // the tenant's only slot, held as by a connect in progress

        ListenableFuture<String> waiting = executor.submit(TENANT_A, () -> "waiting", value -> {});
        await().atMost(5, TimeUnit.SECONDS).until(() -> tenant.getQueueLength() == 1);

        tenant.release();
        // a step arriving right at the release (e.g. the tenant's next retry to a broker that is down) must not take the
        // freed slot ahead of the step already waiting: a non-fair semaphore would let it through
        boolean overtaken = tenant.tryAcquire(0, TimeUnit.MILLISECONDS);

        assertThat(overtaken).isFalse();
        assertThat(waiting.get(5, TimeUnit.SECONDS)).isEqualTo("waiting");
    }

    @Test
    void tenantAtItsLimitDoesNotBlockAnyOfManyOtherTenants() throws Exception {
        // more tenants than a fixed set of 1024 stripes would hold apart: some would share tenant A's semaphore
        executor = new RuleNodeInitExecutor(4096, 1, 60_000);
        executor.submit(TENANT_A, () -> blockedStep(new AtomicInteger()), value -> {});

        List<ListenableFuture<String>> others = new ArrayList<>();
        for (int i = 0; i < 3000; i++) {
            others.add(executor.submit(TenantId.fromUUID(UUID.randomUUID()), () -> "ok", value -> {}));
        }

        assertThat(Futures.allAsList(others).get(10, TimeUnit.SECONDS)).hasSize(3000).containsOnly("ok");
        release.countDown();
    }

    private String blockedStep(AtomicInteger running) throws InterruptedException {
        running.incrementAndGet();
        try {
            release.await();
            return "done";
        } finally {
            running.decrementAndGet();
        }
    }

    private static void awaitIgnoringInterrupts(CountDownLatch latch) {
        boolean interrupted = false;
        while (true) {
            try {
                latch.await();
                break;
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }

}

// SPDX-FileCopyrightText: Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: BUSL-1.1
package org.thingsboard.server.service.executors;

import com.google.common.util.concurrent.ListenableFuture;
import com.google.common.util.concurrent.MoreExecutors;
import com.google.common.util.concurrent.SettableFuture;
import com.google.common.util.concurrent.Striped;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.thingsboard.server.common.data.id.TenantId;

import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;

/**
 * Runs the blocking steps of rule node initialization off the rule nodes' actor threads, and is the one place where
 * connects to external systems are limited: clients without an asynchronous API (RabbitMQ), and clients whose
 * asynchronous connects nothing else limits (MQTT: Netty starts every connect at once).
 * <p>
 * Each step runs on its own virtual thread, so a step waiting for a permit or blocked in I/O holds no platform thread.
 * Threads are cheap, sockets are not: the number of steps running at once is limited per tenant and per server, so one
 * tenant's unreachable brokers can't take every connection attempt. A step takes its tenant's permit first, then a
 * server permit, so a tenant waiting on its own limit holds no server permit.
 */
@Slf4j
@Component
public class RuleNodeInitExecutor {

    // Semaphores are created on first use and weakly held: one stays alive only while a step waits for or holds its permits,
    // so memory follows the tenants initializing nodes right now. With this many stripes, two tenants initializing at the
    // same moment practically never share one (a fixed set of 1024 would put ~100 PaaS tenants under one limit).
    private static final int TENANT_STRIPES = 1 << 20;

    private final ExecutorService executor = Executors.newThreadPerTaskExecutor(Thread.ofVirtual().name("rule-node-init-", 0).factory());
    private final Semaphore serverPermits;
    private final Striped<Semaphore> tenantPermits;
    private final long maxWaitMs;

    public RuleNodeInitExecutor(@Value("${actors.rule.node.init_executor.max_concurrent:256}") int maxConcurrent,
                                @Value("${actors.rule.node.init_executor.max_concurrent_per_tenant:32}") int maxConcurrentPerTenant,
                                @Value("${actors.rule.node.init_timeout_ms:120000}") long maxWaitMs) {
        this.serverPermits = new Semaphore(Math.max(1, maxConcurrent), true);
        this.tenantPermits = Striped.lazyWeakSemaphore(TENANT_STRIPES, Math.max(1, maxConcurrentPerTenant));
        this.maxWaitMs = maxWaitMs; // effectively backstop
    }

    /**
     * Runs the step on a virtual thread once permits are available. A step waits for its permits as long as it takes, in
     * line with the others: failing it after a fixed wait would send it to the back of the line, so a tenant's healthy
     * nodes could keep losing their turn to its own unreachable brokers. The rule node's init timeout bounds the whole
     * start, the wait included: the start is cancelled then, and a step still waiting for its permits by then fails with
     * a TimeoutException that says whose limit was reached. Cancelling the returned future interrupts the step, whether
     * it waits for a permit or is blocked in I/O. If the step completes after its future was cancelled, its result is
     * passed to {@code onDiscard}.
     * <p>
     * A step must end when it is interrupted, or have its own timeout: its permits are released only when it returns.
     */
    public <T> ListenableFuture<T> submit(TenantId tenantId, Callable<T> step, Consumer<T> onDiscard) {
        Semaphore tenant = tenantPermits.get(tenantId);
        SettableFuture<T> result = SettableFuture.create();

        Future<?> running = executor.submit(() -> {
            long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(maxWaitMs);
            try {
                if (!acquire(tenant, deadlineNs)) {
                    result.setException(slotTimeout("this tenant's"));
                    return;
                }
                try {
                    if (!acquire(serverPermits, deadlineNs)) {
                        result.setException(slotTimeout("this server's"));
                        return;
                    }
                    try {
                        T value = step.call();
                        if (!result.set(value)) {
                            discard(onDiscard, value); // completed after a cancel: nobody will use it
                        }
                    } finally {
                        serverPermits.release();
                    }
                } finally {
                    tenant.release();
                }
            } catch (Throwable t) {
                result.setException(t); // including an interrupt: the step was cancelled while it waited or ran
            }
        });

        // Interrupt the step on any cancel, so that callers can cancel without interrupting their own futures
        result.addListener(() -> {
            if (result.isCancelled()) {
                running.cancel(true);
            }
        }, MoreExecutors.directExecutor());
        return result;
    }

    private boolean acquire(Semaphore permits, long deadlineNs) throws InterruptedException {
        if (maxWaitMs <= 0) { // the init timeout is disabled
            permits.acquire();
            return true;
        }
        return permits.tryAcquire(Math.max(0, deadlineNs - System.nanoTime()), TimeUnit.NANOSECONDS);
    }

    private TimeoutException slotTimeout(String whose) {
        return new TimeoutException("Waited " + maxWaitMs / 1000 + " s for a rule node init slot: " + whose + " limit of rule " +
                "nodes connecting at once is reached, e.g. because external systems don't respond. Will retry");
    }

    private static <T> void discard(Consumer<T> onDiscard, T value) {
        try {
            onDiscard.accept(value);
        } catch (Exception e) {
            log.warn("Failed to discard the result of a cancelled rule node initialization step", e);
        }
    }

    @PreDestroy
    public void stop() {
        executor.shutdownNow();
    }

}

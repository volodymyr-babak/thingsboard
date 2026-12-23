// SPDX-FileCopyrightText: Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: BUSL-1.1
package org.thingsboard.rule.engine.util;

import org.mockito.stubbing.Answer;

import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

/**
 * Checks that a rule node's blocking init step ends when it is interrupted, as cancelling the node's start does on the
 * rule node init executor. A step that ignored the interrupt would keep its init executor permits until it returned.
 */
public final class InterruptedInitStep {

    private InterruptedInitStep() {
    }

    /**
     * An answer for the mocked blocking call: it blocks until its thread is interrupted, like a connect or a query that
     * doesn't get a reply.
     */
    public static <T> Answer<T> hangUntilInterrupted() {
        return invocation -> {
            new CountDownLatch(1).await();
            throw new IllegalStateException("unreachable");
        };
    }

    /**
     * Runs the step on its own thread, waits until it blocks, interrupts it and returns what it threw. Fails if the step
     * is still running 5 s after the interrupt, or if it returned normally.
     */
    public static Throwable interruptWhileBlocked(Callable<?> step) throws InterruptedException {
        AtomicReference<Throwable> thrown = new AtomicReference<>();
        Thread thread = Thread.ofVirtual().start(() -> {
            try {
                step.call();
            } catch (Throwable t) {
                thrown.set(t);
            }
        });
        await().atMost(5, TimeUnit.SECONDS).until(() -> thread.getState() == Thread.State.WAITING
                || thread.getState() == Thread.State.TIMED_WAITING);

        thread.interrupt();

        thread.join(5000);
        assertThat(thread.isAlive()).as("the init step is still running after the interrupt").isFalse();
        assertThat(thrown.get()).as("the init step returned normally after the interrupt").isNotNull();
        return thrown.get();
    }

}

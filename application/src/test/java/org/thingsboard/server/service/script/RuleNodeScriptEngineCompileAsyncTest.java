// SPDX-FileCopyrightText: Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: BUSL-1.1
package org.thingsboard.server.service.script;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import com.google.common.util.concurrent.Futures;
import com.google.common.util.concurrent.ListenableFuture;
import com.google.common.util.concurrent.SettableFuture;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.thingsboard.script.api.ScriptType;
import org.thingsboard.script.api.TbScriptException;
import org.thingsboard.script.api.js.JsInvokeService;
import org.thingsboard.server.common.data.id.TenantId;

import java.util.UUID;
import java.util.concurrent.ExecutionException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * a script compiles without waiting for it (with the remote JS executor it's a round trip), and fails the same way as the
 * blocking engine constructor.
 */
class RuleNodeScriptEngineCompileAsyncTest {

    private static final TenantId TENANT_ID = TenantId.fromUUID(UUID.randomUUID());
    private static final String SCRIPT = "return {msg: msg, metadata: metadata, msgType: msgType};";

    private JsInvokeService jsInvokeService;
    private SettableFuture<UUID> eval;

    @BeforeEach
    void setUp() {
        jsInvokeService = mock(JsInvokeService.class);
        eval = SettableFuture.create();
        when(jsInvokeService.eval(TENANT_ID, ScriptType.RULE_NODE_SCRIPT, SCRIPT)).thenReturn(eval);
    }

    @Test
    void completesWhenTheScriptIsCompiled() throws Exception {
        ListenableFuture<UUID> compilation = RuleNodeScriptEngine.compileAsync(TENANT_ID, jsInvokeService, ScriptType.RULE_NODE_SCRIPT, SCRIPT);
        assertThat(compilation.isDone()).isFalse();

        UUID scriptId = UUID.randomUUID();
        eval.set(scriptId);

        assertThat(compilation.get()).isEqualTo(scriptId);
    }

    @Test
    void compilationErrorIsPassedThroughAndIsUnrecoverable() {
        ListenableFuture<UUID> compilation = RuleNodeScriptEngine.compileAsync(TENANT_ID, jsInvokeService, ScriptType.RULE_NODE_SCRIPT, SCRIPT);
        TbScriptException error = new TbScriptException(UUID.randomUUID(), TbScriptException.ErrorCode.COMPILATION, SCRIPT, new RuntimeException("SyntaxError"));

        eval.setException(error);

        assertThatThrownBy(compilation::get).isInstanceOf(ExecutionException.class).cause().isSameAs(error);
        assertThat(error.isUnrecoverable()).isTrue();
    }

    @Test
    void timeoutIsPassedThroughAndIsRetried() {
        ListenableFuture<UUID> compilation = RuleNodeScriptEngine.compileAsync(TENANT_ID, jsInvokeService, ScriptType.RULE_NODE_SCRIPT, SCRIPT);
        TbScriptException timeout = new TbScriptException(UUID.randomUUID(), TbScriptException.ErrorCode.TIMEOUT, SCRIPT, new RuntimeException("timeout"));

        eval.setException(timeout);

        assertThatThrownBy(compilation::get).isInstanceOf(ExecutionException.class).cause().isSameAs(timeout);
        assertThat(timeout.isUnrecoverable()).isFalse();
    }

    @Test
    void otherErrorIsWrappedAsBefore() {
        ListenableFuture<UUID> compilation = RuleNodeScriptEngine.compileAsync(TENANT_ID, jsInvokeService, ScriptType.RULE_NODE_SCRIPT, SCRIPT);

        eval.setException(new IllegalStateException("No js-executor available"));

        assertThatThrownBy(compilation::get).isInstanceOf(ExecutionException.class).cause()
                .isInstanceOf(RuntimeException.class)
                .hasMessage("Unexpected error when creating script engine: No js-executor available");
    }

    @Test
    void cancellingCancelsTheCompilation() {
        ListenableFuture<UUID> compilation = RuleNodeScriptEngine.compileAsync(TENANT_ID, jsInvokeService, ScriptType.RULE_NODE_SCRIPT, SCRIPT);

        compilation.cancel(false); // e.g. the rule node was updated or stopped while the script was compiling

        assertThat(eval.isCancelled()).isTrue(); // so a late compile reply registers no script to release
    }

    @Test
    void blockingConstructorThrowsTheCompilationErrorAsBefore() {
        TbScriptException error = new TbScriptException(UUID.randomUUID(), TbScriptException.ErrorCode.COMPILATION, SCRIPT, new RuntimeException("SyntaxError"));
        when(jsInvokeService.eval(TENANT_ID, ScriptType.RULE_NODE_SCRIPT, SCRIPT)).thenReturn(Futures.immediateFailedFuture(error));

        assertThatThrownBy(() -> new RuleNodeJsScriptEngine(TENANT_ID, jsInvokeService, SCRIPT)).isSameAs(error);
    }

    @Test
    void remoteCompilationIsNotWaitedFor() {
        when(jsInvokeService.isRemote()).thenReturn(true);

        ListenableFuture<UUID> compilation = RuleNodeScriptEngine.awaitIfLocal(jsInvokeService, eval);

        assertThat(compilation).isSameAs(eval);
        assertThat(compilation.isDone()).isFalse();
    }

    @Test
    void localCompilationIsWaitedForSoTheNodeStartsSynchronously() throws Exception {
        UUID scriptId = UUID.randomUUID();
        Thread compiler = Thread.ofVirtual().start(() -> {
            try {
                Thread.sleep(50); // a local engine compiles on its own executor
            } catch (InterruptedException ignored) {
            }
            eval.set(scriptId);
        });

        ListenableFuture<UUID> compilation = RuleNodeScriptEngine.awaitIfLocal(jsInvokeService, eval);

        assertThat(compilation.isDone()).isTrue();
        assertThat(compilation.get()).isEqualTo(scriptId);
        compiler.join();
    }

    @Test
    void localCompilationErrorIsReturnedAsACompletedFailedFuture() {
        TbScriptException error = new TbScriptException(UUID.randomUUID(), TbScriptException.ErrorCode.COMPILATION, SCRIPT, new RuntimeException("SyntaxError"));
        eval.setException(error);

        ListenableFuture<UUID> compilation = RuleNodeScriptEngine.awaitIfLocal(jsInvokeService, eval);

        assertThat(compilation.isDone()).isTrue();
        assertThatThrownBy(compilation::get).isInstanceOf(ExecutionException.class).cause().isSameAs(error);
    }

    @Test
    void interruptWhileAwaitingCancelsTheCompilation() throws Exception {
        AtomicReference<Throwable> thrown = new AtomicReference<>();
        Thread waiter = Thread.ofVirtual().start(() -> {
            try {
                RuleNodeScriptEngine.awaitOrCancel(eval); // on the rule node init executor
            } catch (Throwable t) {
                thrown.set(t);
            }
        });
        await().atMost(5, TimeUnit.SECONDS).until(() -> waiter.getState() == Thread.State.WAITING);

        waiter.interrupt(); // the rule node's start was cancelled

        waiter.join(5000);
        assertThat(thrown.get()).isInstanceOf(InterruptedException.class);
        assertThat(eval.isCancelled()).isTrue(); // a remote reply arriving later registers no script
    }

}

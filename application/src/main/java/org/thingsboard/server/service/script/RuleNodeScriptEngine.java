// SPDX-FileCopyrightText: Copyright The ThingsBoard Authors
// SPDX-FileCopyrightText: Modifications Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: Apache-2.0 AND BUSL-1.1
package org.thingsboard.server.service.script;

import com.google.common.util.concurrent.Futures;
import com.google.common.util.concurrent.ListenableFuture;
import lombok.extern.slf4j.Slf4j;
import org.thingsboard.rule.engine.api.ScriptEngine;
import org.thingsboard.script.api.ScriptInvokeService;
import org.thingsboard.script.api.ScriptType;
import org.thingsboard.script.api.TbScriptException;
import org.thingsboard.server.common.data.id.CustomerId;
import org.thingsboard.server.common.data.id.TenantId;
import org.thingsboard.server.common.data.kv.KvEntry;
import org.thingsboard.server.common.msg.TbMsg;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutionException;

import static com.google.common.util.concurrent.MoreExecutors.directExecutor;

@Slf4j
public abstract class RuleNodeScriptEngine<T extends ScriptInvokeService, R> implements ScriptEngine {

    private final T scriptInvokeService;

    protected final UUID scriptId;
    private final TenantId tenantId;

    public RuleNodeScriptEngine(TenantId tenantId, T scriptInvokeService, ScriptType scriptType, String script, String... argNames) {
        this(tenantId, scriptInvokeService, await(compileAsync(tenantId, scriptInvokeService, scriptType, script, argNames)));
    }

    protected RuleNodeScriptEngine(TenantId tenantId, T scriptInvokeService, UUID scriptId) {
        this.tenantId = tenantId;
        this.scriptInvokeService = scriptInvokeService;
        this.scriptId = scriptId;
    }

    /**
     * Compiles the script without waiting for it: with the remote JS executor the compilation is a round trip to the
     * executor. The future completes on the script service's thread, and fails with the script service's
     * {@link TbScriptException} (a compilation error is unrecoverable, a timeout is not) or a RuntimeException.
     * Cancelling it before the reply arrives leaves nothing to release with the remote JS executor. A local service (TBEL,
     * Nashorn) registers the script inside its own task, which a cancel doesn't stop, so wait for a local compilation with
     * {@link #awaitIfLocal} rather than cancelling it.
     */
    public static ListenableFuture<UUID> compileAsync(TenantId tenantId, ScriptInvokeService scriptInvokeService,
                                                      ScriptType scriptType, String script, String... argNames) {
        return Futures.catching(scriptInvokeService.eval(tenantId, scriptType, script, argNames), Exception.class, e -> {
            if (e instanceof TbScriptException scriptException) {
                throw scriptException;
            }
            throw new RuntimeException("Unexpected error when creating script engine: " + e.getMessage(), e);
        }, directExecutor());
    }

    // Waits for a compilation and throws its failure unwrapped, as the blocking constructor always did
    public static <V> V await(ListenableFuture<V> future) {
        try {
            return future.get();
        } catch (ExecutionException e) {
            throw unwrap(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RuntimeException("Unexpected error when creating script engine: " + e.getMessage(), e);
        }
    }

    /**
     * Waits for a compilation on a thread that may be interrupted, such as the rule node init executor's: an interrupt
     * cancels the compilation, so that a remote reply arriving later registers no script. Failures are thrown as by
     * {@link #await}.
     */
    public static <V> V awaitOrCancel(ListenableFuture<V> compilation) throws InterruptedException {
        try {
            return compilation.get();
        } catch (InterruptedException e) {
            compilation.cancel(false);
            throw e;
        } catch (ExecutionException e) {
            throw unwrap(e);
        }
    }

    private static RuntimeException unwrap(ExecutionException e) {
        if (e.getCause() instanceof RuntimeException cause) {
            return cause;
        }
        return new RuntimeException("Unexpected error when creating script engine: " + e.getCause().getMessage(), e.getCause());
    }

    public static <V> ListenableFuture<V> awaitIfLocal(ScriptInvokeService scriptInvokeService, ListenableFuture<V> compilation) {
        if (scriptInvokeService.isRemote()) {
            return compilation;
        }
        try {
            return Futures.immediateFuture(await(compilation));
        } catch (RuntimeException e) {
            return Futures.immediateFailedFuture(e);
        }
    }

    protected abstract Object[] prepareArgs(TbMsg msg);

    @Override
    public ListenableFuture<List<TbMsg>> executeUpdateAsync(TbMsg msg) {
        ListenableFuture<R> result = executeScriptAsync(msg);
        return Futures.transform(result, json -> executeUpdateTransform(msg, json), directExecutor());
    }

    protected abstract List<TbMsg> executeUpdateTransform(TbMsg msg, R result);

    @Override
    public ListenableFuture<TbMsg> executeGenerateAsync(TbMsg prevMsg) {
        return Futures.transform(executeScriptAsync(prevMsg), result -> executeGenerateTransform(prevMsg, result), directExecutor());
    }

    protected abstract TbMsg executeGenerateTransform(TbMsg prevMsg, R result);

    @Override
    public ListenableFuture<Boolean> executeAttributesFilterAsync(Map<String, KvEntry> attributes) {
        Object inArgs = prepareAttributes(attributes);
        return Futures.transform(executeScriptAsync(null, inArgs), this::executeFilterTransform, directExecutor());
    }

    protected abstract Object prepareAttributes(Map<String, KvEntry> attributes);

    @Override
    public ListenableFuture<Boolean> executeFilterAsync(TbMsg msg) {
        return Futures.transform(executeScriptAsync(msg), this::executeFilterTransform, directExecutor());
    }

    protected abstract boolean executeFilterTransform(R result);

    @Override
    public ListenableFuture<Set<String>> executeSwitchAsync(TbMsg msg) {
        return Futures.transform(executeScriptAsync(msg), this::executeSwitchTransform, directExecutor()); // usually runs on a callbackExecutor
    }

    protected abstract Set<String> executeSwitchTransform(R result);

    @Override
    public ListenableFuture<String> executeToStringAsync(TbMsg msg) {
        return Futures.transform(executeScriptAsync(msg), this::executeToStringTransform, directExecutor());
    }

    protected abstract String executeToStringTransform(R result);

    ListenableFuture<R> executeScriptAsync(TbMsg msg) {
        log.trace("execute script async, msg {}", msg);
        Object[] inArgs = prepareArgs(msg);
        return executeScriptAsync(msg.getCustomerId(), inArgs[0], inArgs[1], inArgs[2]);
    }

    private ListenableFuture<R> executeScriptAsync(CustomerId customerId, Object... args) {
        return Futures.transform(scriptInvokeService.invokeScript(tenantId, customerId, scriptId, args), this::convertResult, directExecutor());
    }

    public void destroy() {
        scriptInvokeService.release(scriptId);
    }

    protected abstract R convertResult(Object result);

}

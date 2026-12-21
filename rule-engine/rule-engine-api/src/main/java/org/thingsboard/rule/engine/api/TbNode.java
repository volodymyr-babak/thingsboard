// SPDX-FileCopyrightText: Copyright The ThingsBoard Authors
// SPDX-FileCopyrightText: Modifications Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: Apache-2.0 AND BUSL-1.1
package org.thingsboard.rule.engine.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.google.common.util.concurrent.Futures;
import com.google.common.util.concurrent.ListenableFuture;
import org.thingsboard.server.common.data.util.TbPair;
import org.thingsboard.server.common.msg.TbMsg;
import org.thingsboard.server.common.msg.queue.PartitionChangeMsg;

import java.util.concurrent.ExecutionException;

/**
 * Created by ashvayka on 19.01.18.
 */
public interface TbNode {

    void init(TbContext ctx, TbNodeConfiguration configuration) throws TbNodeException;

    void onMsg(TbContext ctx, TbMsg msg) throws ExecutionException, InterruptedException, TbNodeException;

    default void destroy() {
    }

    default void onPartitionChangeMsg(TbContext ctx, PartitionChangeMsg msg) {
    }

    /**
     * Initializes the node without blocking the calling thread, for nodes whose initialization waits on I/O,
     * such as connecting to an external broker. The default implementation calls {@link #init} and returns a
     * completed future, so a node that doesn't override it behaves exactly as before.
     * <p>
     * Called on the rule node's actor thread. Return a future that completes when the node is ready to process
     * messages, or fails with the reason it can't start; a failure is retried unless it is unrecoverable. Until the
     * future completes the node is inactive and messages routed to it fail. The future may be completed on any
     * thread; fields the node sets before completing it are visible to {@link #onMsg}.
     * <p>
     * The future may be cancelled: when the initialization takes too long, or when the node is updated, stopped or
     * moved to another server meanwhile. After a failure or a cancellation {@link #destroy()} is called, so it must
     * release whatever a partial initialization opened.
     */
    default ListenableFuture<Void> initAsync(TbContext ctx, TbNodeConfiguration configuration) throws TbNodeException {
        init(ctx, configuration);
        return Futures.immediateVoidFuture();
    }

    /**
     * Upgrades the configuration from a specific version to the current version specified in the
     * {@link RuleNode} annotation for the instance of {@link TbNode}.
     *
     * @param fromVersion        The version from which the configuration needs to be upgraded.
     * @param oldConfiguration   The old configuration to be upgraded.
     * @return                   A pair consisting of a Boolean flag indicating the success of the upgrade
     *                           and a JsonNode representing the upgraded configuration.
     * @throws TbNodeException   If an error occurs during the upgrade process.
     */
    default TbPair<Boolean, JsonNode> upgrade(int fromVersion, JsonNode oldConfiguration) throws TbNodeException {
        return new TbPair<>(false, oldConfiguration);
    }

}

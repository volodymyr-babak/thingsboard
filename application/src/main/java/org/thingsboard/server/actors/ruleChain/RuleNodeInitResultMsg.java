// SPDX-FileCopyrightText: Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: BUSL-1.1
package org.thingsboard.server.actors.ruleChain;

import org.thingsboard.server.common.msg.MsgType;
import org.thingsboard.server.common.msg.TbActorMsg;

/**
 * Self-message with the outcome of a rule node's asynchronous initialization ({@code TbNode.initAsync}), or its
 * timeout. It is sent from whichever thread completed the initialization, so that the result is applied on the
 * actor's own thread.
 *
 * @param generation the start it belongs to; the result of a start that was replaced or cancelled meanwhile is ignored
 * @param error      the failure, or null if the node is ready
 */
record RuleNodeInitResultMsg(int generation, Throwable error) implements TbActorMsg {

    @Override
    public MsgType getMsgType() {
        return MsgType.RULE_NODE_INIT_RESULT_MSG;
    }

}

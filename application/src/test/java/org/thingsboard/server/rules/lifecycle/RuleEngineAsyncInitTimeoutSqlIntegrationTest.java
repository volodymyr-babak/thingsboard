// SPDX-FileCopyrightText: Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: BUSL-1.1
package org.thingsboard.server.rules.lifecycle;

import org.awaitility.Awaitility;
import org.junit.Test;
import org.springframework.test.context.TestPropertySource;
import org.thingsboard.server.common.data.EventInfo;
import org.thingsboard.server.common.data.id.RuleNodeId;
import org.thingsboard.server.common.data.rule.RuleChain;
import org.thingsboard.server.common.data.rule.RuleNode;
import org.thingsboard.server.dao.service.DaoSqlTest;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The rule node init timeout ({@code actors.rule.node.init_timeout_ms}) bounds an asynchronous start, including its wait
 * for an init executor slot: a start that outlives it is cancelled, its connection closed, and it is retried. Separate
 * from {@link RuleEngineAsyncInitSqlIntegrationTest} because the short timeout would end that class's hanging starts.
 */
@DaoSqlTest
@TestPropertySource(properties = {
        "actors.rule.node.init_timeout_ms=3000",
        "actors.rule.node.init_executor.max_concurrent_per_tenant=1",
        "actors.rule.node.init_retry.initial_delay_ms=500",
        "actors.rule.node.init_retry.max_delay_ms=1000"
})
public class RuleEngineAsyncInitTimeoutSqlIntegrationTest extends AbstractRuleEngineAsyncInitIntegrationTest {

    private static final String INIT_TIMEOUT_ERROR = "Rule node initialization did not complete in 3000 ms";
    private static final String SLOT_TIMEOUT_ERROR = "Waited 3 s for a rule node init slot: this tenant's limit";

    @Test
    public void startThatOutlivesTheInitTimeoutIsCancelledClosesItsConnectionAndIsRetried() throws Exception {
        SilentTcpServer broker = broker();
        // the node's own 60 s connect timeout is longer than the 3 s init timeout: only the actor's timeout can end the start
        RuleNodeId nodeId = createRuleChain("Outlives the init timeout", false,
                List.of(mqttNode("MQTT", broker, HANGING_CONNECT_TIMEOUT_SEC))).getFirstRuleNodeId();
        // creating the chain may start the node twice: count only once a single connect has stayed open for a moment
        Awaitility.await().atMost(TIMEOUT, TimeUnit.SECONDS).during(500, TimeUnit.MILLISECONDS)
                .until(() -> broker.accepted() >= 1 && openConnections(broker) == 1);
        int acceptedBefore = broker.accepted();
        int closedBefore = broker.closed();

        EventInfo failed = awaitFailedStart(nodeId);
        assertThat(failed.getBody().get("error").asText()).contains(INIT_TIMEOUT_ERROR);

        // the timed-out start's connection is closed, and the retry connects again
        awaitAtMost(() -> broker.closed() > closedBefore && broker.accepted() > acceptedBefore);
    }

    @Test
    public void startWaitingForATenantSlotIsBoundedByTheInitTimeout() throws Exception {
        SilentTcpServer broker = broker();
        // one slot per tenant: one node's connect holds it, the other node waits in line for it
        RuleChain ruleChain = createRuleChain("Two nodes, one slot", false, List.of(
                mqttNode("MQTT 1", broker, HANGING_CONNECT_TIMEOUT_SEC),
                mqttNode("MQTT 2", broker, HANGING_CONNECT_TIMEOUT_SEC)));
        awaitAtMost(() -> broker.accepted() >= 1);
        // (the per-tenant limit itself is checked deterministically in RuleNodeInitExecutorTest)

        // both starts end at the init timeout instead of waiting for their 60 s connects. The waiting one may report the
        // executor's slot error or the actor's timeout: both deadlines come from the same setting and start almost together
        for (RuleNode node : getRuleChainMetaData(ruleChain.getId()).getNodes()) {
            assertThat(awaitFailedStart(node.getId()).getBody().get("error").asText())
                    .containsAnyOf(INIT_TIMEOUT_ERROR, SLOT_TIMEOUT_ERROR);
        }
    }

    private EventInfo awaitFailedStart(RuleNodeId nodeId) {
        return Awaitility.await().atMost(TIMEOUT, TimeUnit.SECONDS)
                .until(() -> startedEvents(tenantId, nodeId).stream()
                        .filter(e -> !e.getBody().get("success").asBoolean())
                        .findFirst(), Optional::isPresent)
                .orElseThrow();
    }

}

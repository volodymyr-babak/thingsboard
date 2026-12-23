// SPDX-FileCopyrightText: Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: BUSL-1.1
package org.thingsboard.server.rules.lifecycle;

import org.awaitility.Awaitility;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.thingsboard.common.util.JacksonUtil;
import org.thingsboard.rule.engine.api.EmptyNodeConfiguration;
import org.thingsboard.rule.engine.filter.TbMsgTypeSwitchNode;
import org.thingsboard.rule.engine.mqtt.TbMqttNode;
import org.thingsboard.rule.engine.mqtt.TbMqttNodeConfiguration;
import org.thingsboard.rule.engine.rabbitmq.TbRabbitMqNode;
import org.thingsboard.rule.engine.rabbitmq.TbRabbitMqNodeConfiguration;
import org.thingsboard.server.actors.ActorSystemContext;
import org.thingsboard.server.common.data.EventInfo;
import org.thingsboard.server.common.data.event.EventType;
import org.thingsboard.server.common.data.id.DeviceId;
import org.thingsboard.server.common.data.id.RuleChainId;
import org.thingsboard.server.common.data.id.RuleNodeId;
import org.thingsboard.server.common.data.id.TenantId;
import org.thingsboard.server.common.data.msg.TbMsgType;
import org.thingsboard.server.common.data.rule.RuleChain;
import org.thingsboard.server.common.data.rule.RuleChainMetaData;
import org.thingsboard.server.common.data.rule.RuleNode;
import org.thingsboard.server.common.msg.TbMsg;
import org.thingsboard.server.common.msg.TbMsgMetaData;
import org.thingsboard.server.common.msg.queue.QueueToRuleEngineMsg;
import org.thingsboard.server.common.msg.queue.TbMsgCallback;
import org.thingsboard.server.controller.AbstractRuleEngineControllerTest;
import org.thingsboard.server.dao.service.DaoSqlTest;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Rule nodes that connect to an external broker start asynchronously: while a broker doesn't answer, their starts hold
 * no rule-dispatcher thread, so other rule chains keep processing, and a cancelled start ends and closes its connection.
 * Runs the real actor system and the real MQTT and RabbitMQ clients against {@link SilentTcpServer}, a broker that
 * accepts connections and never answers.
 */
@DaoSqlTest
@TestPropertySource(properties = {
        // Other tenants stall only once blocked inits hold every rule-dispatcher thread, so the pool is small here:
        // with a synchronous init, the 4 hanging MQTT starts of the isolation test would hold both threads.
        "actors.system.rule_dispatcher_pool_size=2",
        "actors.rule.node.init_retry.initial_delay_ms=500",
        "actors.rule.node.init_retry.max_delay_ms=1000"
})
public class RuleEngineAsyncInitSqlIntegrationTest extends AbstractRuleEngineControllerTest {

    private static final int HANGING_CONNECT_TIMEOUT_SEC = 60;

    @Autowired
    private ActorSystemContext actorSystem;

    private final List<SilentTcpServer> brokers = new ArrayList<>();
    private final List<RuleChainId> tenantRuleChains = new ArrayList<>();

    @Before
    public void beforeTest() throws Exception {
        loginTenantAdmin();
        ruleChainService.deleteRuleChainsByTenantId(tenantId);
    }

    @After
    public void afterTest() throws Exception {
        loginTenantAdmin();
        for (RuleChainId ruleChainId : tenantRuleChains) {
            doDelete("/api/ruleChain/" + ruleChainId.getId()).andExpect(status().isOk()); // stops the MQTT nodes
        }
        for (SilentTcpServer broker : brokers) {
            broker.close();
        }
    }

    @Test
    public void otherTenantsKeepProcessingWhileRuleNodesWaitForAnUnresponsiveBroker() throws Exception {
        // tenant B: a simple root rule chain
        loginDifferentTenant();
        ruleChainService.deleteRuleChainsByTenantId(differentTenantId);
        RuleNodeId otherTenantNode = firstNodeId(createRuleChain("Other tenant root", true, List.of(switchNode())));
        awaitStartedSuccessfully(differentTenantId, otherTenantNode);

        // tenant A: 4 MQTT nodes whose broker never answers, so their starts stay pending for a minute
        loginTenantAdmin();
        SilentTcpServer broker = broker();
        List<RuleNode> mqttNodes = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            mqttNodes.add(mqttNode("MQTT " + i, broker, HANGING_CONNECT_TIMEOUT_SEC));
        }
        RuleChain mqttChain = createRuleChain("Unresponsive broker", false, mqttNodes);
        // with a synchronous init, only as many connects as dispatcher threads (2) would be under way
        awaitAtMost(() -> broker.accepted() >= 2);

        List<TbMsgCallback> callbacks = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            TbMsgCallback callback = callback();
            callbacks.add(callback);
            actorSystem.tell(new QueueToRuleEngineMsg(differentTenantId, telemetryMsg(callback), null, null));
        }

        // the other tenant's messages don't wait for the connects
        for (TbMsgCallback callback : callbacks) {
            Mockito.verify(callback, Mockito.timeout(TimeUnit.SECONDS.toMillis(10))).onSuccess();
        }
        for (RuleNode node : getRuleChainMetaData(mqttChain.getId()).getNodes()) {
            assertThat(startedEvents(tenantId, node.getId())).as("STARTED of a node whose connect is pending").isEmpty();
        }
    }

    @Test
    public void startIsRecordedOnlyWhenItEndsAndAFailedConnectIsRetried() throws Exception {
        SilentTcpServer broker = broker();
        RuleNodeId nodeId = firstNodeId(createRuleChain("Connect times out", false, List.of(mqttNode("MQTT", broker, 2))));

        awaitAtMost(() -> broker.accepted() >= 1);
        assertThat(startedEvents(tenantId, nodeId)).as("STARTED while the connect is pending").isEmpty();

        // the broker doesn't answer within the node's 2 s connect timeout: the start fails and is recorded
        List<EventInfo> failed = Awaitility.await().atMost(TIMEOUT, TimeUnit.SECONDS)
                .until(() -> startedEvents(tenantId, nodeId), events -> !events.isEmpty());
        assertThat(failed.get(0).getBody().get("success").asBoolean()).isFalse();
        assertThat(failed.get(0).getBody().get("error").asText()).contains("Failed to connect to MQTT broker");

        // and retried
        awaitAtMost(() -> broker.accepted() >= 2);
    }

    @Test
    public void savingTheRuleChainDuringAPendingStartReplacesItAndClosesItsConnection() throws Exception {
        SilentTcpServer broker = broker();
        RuleChain ruleChain = createRuleChain("Saved while starting", false, List.of(mqttNode("MQTT", broker, HANGING_CONNECT_TIMEOUT_SEC)));
        // creating the rule chain may start the node more than once; what counts is one pending start, one open connection
        awaitAtMost(() -> broker.accepted() >= 1 && openConnections(broker) == 1);
        int acceptedBefore = broker.accepted();
        int closedBefore = broker.closed();

        RuleChainMetaData metaData = getRuleChainMetaData(ruleChain.getId());
        RuleNode node = metaData.getNodes().get(0);
        TbMqttNodeConfiguration changed = JacksonUtil.treeToValue(node.getConfiguration(), TbMqttNodeConfiguration.class);
        changed.setTopicPattern("changed-topic");
        node.setConfiguration(JacksonUtil.valueToTree(changed));
        saveRuleChainMetaData(metaData);

        // the pending start is cancelled (its connect interrupted, its client disconnected) and a new one begins
        awaitAtMost(() -> broker.accepted() > acceptedBefore && broker.closed() > closedBefore && openConnections(broker) == 1);

        doDelete("/api/ruleChain/" + ruleChain.getId().getId()).andExpect(status().isOk());
        tenantRuleChains.remove(ruleChain.getId());
        // stopping the node cancels the new pending start too: no connection is left open
        awaitAtMost(() -> openConnections(broker) == 0);
    }

    @Test
    public void deletingARabbitMqNodeWaitingForAnUnresponsiveBrokerClosesItsConnection() throws Exception {
        SilentTcpServer broker = broker();
        // amqp-client waits for the handshake without reacting to interrupts, until its handshake timeout. With 120 s, only
        // closing the socket when the start is cancelled can end the step within the test's wait.
        RuleChain ruleChain = createRuleChain("Unresponsive RabbitMQ", false, List.of(rabbitMqNode("RabbitMQ", broker, 120_000)));
        // the real AMQP client connected and waits for the broker's Connection.Start, which never comes
        awaitAtMost(() -> broker.accepted() >= 1 && openConnections(broker) == 1);

        doDelete("/api/ruleChain/" + ruleChain.getId().getId()).andExpect(status().isOk());
        tenantRuleChains.remove(ruleChain.getId());

        // stopping the node cancels its start: the init executor interrupts the step and the connection is closed
        awaitAtMost(() -> openConnections(broker) == 0);
    }

    private static int openConnections(SilentTcpServer broker) {
        return broker.accepted() - broker.closed();
    }

    private SilentTcpServer broker() throws Exception {
        SilentTcpServer broker = new SilentTcpServer();
        brokers.add(broker);
        return broker;
    }

    private RuleChain createRuleChain(String name, boolean root, List<RuleNode> nodes) throws Exception {
        RuleChain ruleChain = new RuleChain();
        ruleChain.setName(name);
        ruleChain.setRoot(root);
        ruleChain = saveRuleChain(ruleChain);
        if (!root) {
            tenantRuleChains.add(ruleChain.getId());
        }
        RuleChainMetaData metaData = new RuleChainMetaData();
        metaData.setRuleChainId(ruleChain.getId());
        metaData.setNodes(nodes);
        metaData.setFirstNodeIndex(0);
        saveRuleChainMetaData(metaData);
        return getRuleChain(ruleChain.getId());
    }

    private RuleNodeId firstNodeId(RuleChain ruleChain) {
        return ruleChain.getFirstRuleNodeId();
    }

    private static RuleNode mqttNode(String name, SilentTcpServer broker, int connectTimeoutSec) {
        TbMqttNodeConfiguration configuration = new TbMqttNodeConfiguration().defaultConfiguration();
        configuration.setHost("127.0.0.1");
        configuration.setPort(broker.port());
        configuration.setConnectTimeoutSec(connectTimeoutSec);
        return ruleNode(name, TbMqttNode.class, JacksonUtil.valueToTree(configuration));
    }

    private static RuleNode rabbitMqNode(String name, SilentTcpServer broker, int handshakeTimeoutMs) {
        TbRabbitMqNodeConfiguration configuration = new TbRabbitMqNodeConfiguration().defaultConfiguration();
        configuration.setHost("127.0.0.1");
        configuration.setPort(broker.port());
        configuration.setHandshakeTimeout(handshakeTimeoutMs);
        return ruleNode(name, TbRabbitMqNode.class, JacksonUtil.valueToTree(configuration));
    }

    private static RuleNode switchNode() {
        return ruleNode("Message type switch", TbMsgTypeSwitchNode.class, JacksonUtil.valueToTree(new EmptyNodeConfiguration().defaultConfiguration()));
    }

    private static RuleNode ruleNode(String name, Class<?> type, com.fasterxml.jackson.databind.JsonNode configuration) {
        RuleNode ruleNode = new RuleNode();
        ruleNode.setName(name);
        ruleNode.setType(type.getName());
        ruleNode.setConfigurationVersion(type.getAnnotation(org.thingsboard.rule.engine.api.RuleNode.class).version());
        ruleNode.setConfiguration(configuration);
        return ruleNode;
    }

    private void awaitStartedSuccessfully(TenantId tenantId, RuleNodeId nodeId) {
        Awaitility.await().atMost(TIMEOUT, TimeUnit.SECONDS).until(() -> startedEvents(tenantId, nodeId).stream()
                .anyMatch(e -> e.getBody().get("success").asBoolean()));
    }

    private List<EventInfo> startedEvents(TenantId tenantId, RuleNodeId nodeId) throws Exception {
        return getEvents(tenantId, nodeId, EventType.LC_EVENT, 100).getData().stream()
                .filter(e -> e.getBody().has("event") && "STARTED".equals(e.getBody().get("event").asText()))
                .toList();
    }

    private static void awaitAtMost(java.util.concurrent.Callable<Boolean> condition) {
        Awaitility.await().pollInterval(50, TimeUnit.MILLISECONDS).atMost(TIMEOUT, TimeUnit.SECONDS).until(condition);
    }

    private static TbMsgCallback callback() {
        TbMsgCallback callback = Mockito.mock(TbMsgCallback.class);
        Mockito.when(callback.isMsgValid()).thenReturn(true);
        return callback;
    }

    private static TbMsg telemetryMsg(TbMsgCallback callback) {
        return TbMsg.newMsg()
                .type(TbMsgType.POST_TELEMETRY_REQUEST)
                .originator(new DeviceId(UUID.randomUUID()))
                .copyMetaData(TbMsgMetaData.EMPTY)
                .data(TbMsg.EMPTY_JSON_OBJECT)
                .callback(callback)
                .build();
    }

}

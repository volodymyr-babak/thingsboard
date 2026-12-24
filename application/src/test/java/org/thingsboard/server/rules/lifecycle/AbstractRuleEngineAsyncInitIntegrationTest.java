// SPDX-FileCopyrightText: Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: BUSL-1.1
package org.thingsboard.server.rules.lifecycle;

import com.fasterxml.jackson.databind.JsonNode;
import org.awaitility.Awaitility;
import org.junit.After;
import org.junit.Before;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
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
import org.thingsboard.server.common.msg.queue.TbMsgCallback;
import org.thingsboard.server.controller.AbstractRuleEngineControllerTest;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.TimeUnit;

import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Shared setup for the async rule node init integration tests: brokers that never answer ({@link SilentTcpServer}),
 * rule chains with MQTT, RabbitMQ and simple nodes, and their lifecycle events. Rule chains created here are deleted
 * after each test, which stops their nodes.
 */
public abstract class AbstractRuleEngineAsyncInitIntegrationTest extends AbstractRuleEngineControllerTest {

    protected static final int HANGING_CONNECT_TIMEOUT_SEC = 60;

    @Autowired
    protected ActorSystemContext actorSystem;

    private final List<SilentTcpServer> brokers = new ArrayList<>();
    protected final List<RuleChainId> tenantRuleChains = new ArrayList<>();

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

    protected static int openConnections(SilentTcpServer broker) {
        return broker.accepted() - broker.closed();
    }

    protected SilentTcpServer broker() throws Exception {
        SilentTcpServer broker = new SilentTcpServer();
        brokers.add(broker);
        return broker;
    }

    protected RuleChain createRuleChain(String name, boolean root, List<RuleNode> nodes) throws Exception {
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

    protected static RuleNode mqttNode(String name, SilentTcpServer broker, int connectTimeoutSec) {
        TbMqttNodeConfiguration configuration = new TbMqttNodeConfiguration().defaultConfiguration();
        configuration.setHost("127.0.0.1");
        configuration.setPort(broker.port());
        configuration.setConnectTimeoutSec(connectTimeoutSec);
        return ruleNode(name, TbMqttNode.class, JacksonUtil.valueToTree(configuration));
    }

    protected static RuleNode rabbitMqNode(String name, SilentTcpServer broker, int handshakeTimeoutMs) {
        TbRabbitMqNodeConfiguration configuration = new TbRabbitMqNodeConfiguration().defaultConfiguration();
        configuration.setHost("127.0.0.1");
        configuration.setPort(broker.port());
        configuration.setHandshakeTimeout(handshakeTimeoutMs);
        return ruleNode(name, TbRabbitMqNode.class, JacksonUtil.valueToTree(configuration));
    }

    protected static RuleNode switchNode() {
        return ruleNode("Message type switch", TbMsgTypeSwitchNode.class, JacksonUtil.valueToTree(new EmptyNodeConfiguration().defaultConfiguration()));
    }

    protected static RuleNode ruleNode(String name, Class<?> type, JsonNode configuration) {
        RuleNode ruleNode = new RuleNode();
        ruleNode.setName(name);
        ruleNode.setType(type.getName());
        ruleNode.setConfigurationVersion(type.getAnnotation(org.thingsboard.rule.engine.api.RuleNode.class).version());
        ruleNode.setConfiguration(configuration);
        return ruleNode;
    }

    protected void awaitStartedSuccessfully(TenantId tenantId, RuleNodeId nodeId) {
        Awaitility.await().atMost(TIMEOUT, TimeUnit.SECONDS).until(() -> startedEvents(tenantId, nodeId).stream()
                .anyMatch(e -> e.getBody().get("success").asBoolean()));
    }

    protected List<EventInfo> startedEvents(TenantId tenantId, RuleNodeId nodeId) throws Exception {
        return getEvents(tenantId, nodeId, EventType.LC_EVENT, 100).getData().stream()
                .filter(e -> e.getBody().has("event") && "STARTED".equals(e.getBody().get("event").asText()))
                .toList();
    }

    protected static void awaitAtMost(Callable<Boolean> condition) {
        Awaitility.await().pollInterval(50, TimeUnit.MILLISECONDS).atMost(TIMEOUT, TimeUnit.SECONDS).until(condition);
    }

    protected static TbMsgCallback callback() {
        TbMsgCallback callback = Mockito.mock(TbMsgCallback.class);
        Mockito.when(callback.isMsgValid()).thenReturn(true);
        return callback;
    }

    protected static TbMsg telemetryMsg(TbMsgCallback callback) {
        return TbMsg.newMsg()
                .type(TbMsgType.POST_TELEMETRY_REQUEST)
                .originator(new DeviceId(UUID.randomUUID()))
                .copyMetaData(TbMsgMetaData.EMPTY)
                .data(TbMsg.EMPTY_JSON_OBJECT)
                .callback(callback)
                .build();
    }

}

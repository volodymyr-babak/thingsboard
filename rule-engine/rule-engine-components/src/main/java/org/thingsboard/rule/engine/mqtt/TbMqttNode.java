// SPDX-FileCopyrightText: Copyright The ThingsBoard Authors
// SPDX-FileCopyrightText: Modifications Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: Apache-2.0 AND BUSL-1.1
package org.thingsboard.rule.engine.mqtt;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.common.util.concurrent.Futures;
import com.google.common.util.concurrent.ListenableFuture;
import com.google.common.util.concurrent.MoreExecutors;
import io.netty.buffer.Unpooled;
import io.netty.handler.codec.mqtt.MqttQoS;
import io.netty.handler.codec.mqtt.MqttVersion;
import io.netty.handler.ssl.SslContext;
import io.netty.util.concurrent.Promise;
import org.thingsboard.common.util.JacksonUtil;
import org.thingsboard.mqtt.MqttClient;
import org.thingsboard.mqtt.MqttClientConfig;
import org.thingsboard.mqtt.MqttConnectResult;
import org.thingsboard.rule.engine.api.MqttClientSettings;
import org.thingsboard.rule.engine.api.RuleNode;
import org.thingsboard.rule.engine.api.TbContext;
import org.thingsboard.rule.engine.api.TbNodeConfiguration;
import org.thingsboard.rule.engine.api.TbNodeException;
import org.thingsboard.rule.engine.api.util.TbNodeUtils;
import org.thingsboard.rule.engine.credentials.BasicCredentials;
import org.thingsboard.rule.engine.credentials.ClientCredentials;
import org.thingsboard.rule.engine.credentials.CredentialsType;
import org.thingsboard.rule.engine.external.TbAbstractExternalNode;
import org.thingsboard.server.common.data.StringUtils;
import org.thingsboard.server.common.data.plugin.ComponentClusteringMode;
import org.thingsboard.server.common.data.plugin.ComponentType;
import org.thingsboard.server.common.data.util.TbPair;
import org.thingsboard.server.common.msg.TbMsg;
import org.thingsboard.server.common.msg.TbMsgMetaData;

import javax.net.ssl.SSLException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

@RuleNode(
        type = ComponentType.EXTERNAL,
        name = "mqtt",
        configClazz = TbMqttNodeConfiguration.class,
        version = 2,
        clusteringMode = ComponentClusteringMode.USER_PREFERENCE,
        nodeDescription = "Publish messages to the MQTT broker",
        nodeDetails = "Will publish message payload to the MQTT broker with QoS <b>AT_LEAST_ONCE</b>.",
        configDirective = "tbExternalNodeMqttConfig",
        icon = "call_split",
        hasSecrets = true,
        docUrl = "https://thingsboard.io/docs/user-guide/rule-engine-2-0/nodes/external/mqtt/"
)
public class TbMqttNode extends TbAbstractExternalNode {

    private static final int MQTT_3_MAX_CLIENT_ID_LENGTH = 23;
    private static final int MQTT_5_MAX_CLIENT_ID_LENGTH = 256;

    protected TbMqttNodeConfiguration mqttNodeConfiguration;
    protected MqttClient mqttClient;

    // Blocking variant, for callers that need the node ready on return; the rule engine uses initAsync
    @Override
    public void init(TbContext ctx, TbNodeConfiguration configuration) throws TbNodeException {
        TbNodeUtils.awaitInit(initAsync(ctx, configuration));
    }

    @Override
    public ListenableFuture<Void> initAsync(TbContext ctx, TbNodeConfiguration configuration) throws TbNodeException {
        super.init(ctx);
        this.mqttNodeConfiguration = loadConfiguration(configuration);
        return Futures.transform(connectClient(ctx), client -> {
            this.mqttClient = client;
            return null;
        }, MoreExecutors.directExecutor());
    }

    protected TbMqttNodeConfiguration loadConfiguration(TbNodeConfiguration configuration) throws TbNodeException {
        return TbNodeUtils.convert(configuration, TbMqttNodeConfiguration.class);
    }

    @Override
    public void onMsg(TbContext ctx, TbMsg msg) {
        String topic = TbNodeUtils.processPattern(mqttNodeConfiguration.getTopicPattern(), msg);
        var tbMsg = ackIfNeeded(ctx, msg);
        this.mqttClient.publish(topic, Unpooled.wrappedBuffer(getData(tbMsg, mqttNodeConfiguration.isParseToPlainText()).getBytes(StandardCharsets.UTF_8)),
                        MqttQoS.AT_LEAST_ONCE, mqttNodeConfiguration.isRetainedMessage())
                .addListener(future -> {
                            if (future.isSuccess()) {
                                tellSuccess(ctx, tbMsg);
                            } else {
                                tellFailure(ctx, processException(tbMsg, future.cause()), future.cause());
                            }
                        }
                );
    }

    private TbMsg processException(TbMsg origMsg, Throwable e) {
        TbMsgMetaData metaData = origMsg.getMetaData().copy();
        metaData.putValue("error", e.getClass() + ": " + e.getMessage());
        return origMsg.transform()
                .metaData(metaData)
                .build();
    }

    @Override
    public void destroy() {
        if (mqttClient != null) {
            mqttClient.disconnect();
        }
    }

    String getOwnerId(TbContext ctx) {
        return "Tenant[" + ctx.getTenantId().getId() + "]RuleNode[" + ctx.getSelf().getId().getId() + "]";
    }

    protected ListenableFuture<MqttClient> connectClient(TbContext ctx) throws TbNodeException {
        MqttClient client;
        try {
            MqttClientConfig config = new MqttClientConfig(getSslContext());
            config.setOwnerId(getOwnerId(ctx));
            if (!StringUtils.isEmpty(mqttNodeConfiguration.getClientId())) {
                config.setClientId(getClientId(ctx));
            }
            config.setCleanSession(mqttNodeConfiguration.isCleanSession());
            config.setProtocolVersion(mqttNodeConfiguration.getProtocolVersion());

            MqttClientSettings mqttClientSettings = ctx.getMqttClientSettings();
            config.setRetransmissionConfig(new MqttClientConfig.RetransmissionConfig(
                    mqttClientSettings.getRetransmissionMaxAttempts(),
                    mqttClientSettings.getRetransmissionInitialDelayMillis(),
                    mqttClientSettings.getRetransmissionJitterFactor()
            ));

            prepareMqttClientConfig(config);
            client = getMqttClient(ctx, config);
            client.setEventLoop(ctx.getSharedEventLoop());
        } catch (TbNodeException e) {
            throw e;
        } catch (Exception e) {
            throw new TbNodeException(e);
        }
        return ctx.executeBlockingInit(() -> connect(client), MqttClient::disconnect);
    }

    private MqttClient connect(MqttClient client) throws TbNodeException {
        String hostPort = mqttNodeConfiguration.getHost() + ":" + mqttNodeConfiguration.getPort();
        Promise<MqttConnectResult> connectFuture = client.connect(mqttNodeConfiguration.getHost(), mqttNodeConfiguration.getPort());
        try {
            MqttConnectResult result = connectFuture.get(mqttNodeConfiguration.getConnectTimeoutSec(), TimeUnit.SECONDS);
            if (!result.isSuccess()) {
                throw new RuntimeException(String.format("Failed to connect to MQTT broker at %s. Result code is: %s", hostPort, result.getReturnCode()));
            }
            return client;
        } catch (Exception e) {
            connectFuture.cancel(true);
            client.disconnect();
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            if (e instanceof TimeoutException) {
                throw new TbNodeException(new RuntimeException(String.format("Failed to connect to MQTT broker at %s.", hostPort)));
            }
            throw new TbNodeException(e instanceof ExecutionException && e.getCause() instanceof Exception cause ? cause : e);
        }
    }

    private String getClientId(TbContext ctx) throws TbNodeException {
        String clientId = mqttNodeConfiguration.isAppendClientIdSuffix() ?
                mqttNodeConfiguration.getClientId() + "_" + ctx.getServiceId() :
                mqttNodeConfiguration.getClientId();
        int maxLength = mqttNodeConfiguration.getProtocolVersion() == MqttVersion.MQTT_3_1 ? MQTT_3_MAX_CLIENT_ID_LENGTH : MQTT_5_MAX_CLIENT_ID_LENGTH;
        if (clientId.length() > maxLength) {
            throw new TbNodeException("The length of Client ID cannot be longer than " + maxLength + ", but current length is " + clientId.length() + ".", true);
        }
        return clientId;
    }

    MqttClient getMqttClient(TbContext ctx, MqttClientConfig config) {
        return MqttClient.create(config, null, ctx.getExternalCallExecutor());
    }

    protected void prepareMqttClientConfig(MqttClientConfig config) {
        ClientCredentials credentials = mqttNodeConfiguration.getCredentials();
        if (credentials.getType() == CredentialsType.BASIC) {
            BasicCredentials basicCredentials = (BasicCredentials) credentials;
            config.setUsername(basicCredentials.getUsername());
            config.setPassword(basicCredentials.getPassword());
        }
    }

    private SslContext getSslContext() throws SSLException {
        return mqttNodeConfiguration.isSsl() ? mqttNodeConfiguration.getCredentials().initSslContext() : null;
    }

    private String getData(TbMsg tbMsg, boolean parseToPlainText) {
        if (parseToPlainText) {
            return JacksonUtil.toPlainText(tbMsg.getData());
        }
        return tbMsg.getData();
    }

    @Override
    public TbPair<Boolean, JsonNode> upgrade(int fromVersion, JsonNode oldConfiguration) throws TbNodeException {
        boolean hasChanges = false;
        switch (fromVersion) {
            case 0:
                String parseToPlainText = "parseToPlainText";
                if (!oldConfiguration.has(parseToPlainText)) {
                    hasChanges = true;
                    ((ObjectNode) oldConfiguration).put(parseToPlainText, false);
                }
            case 1:
                String protocolVersion = "protocolVersion";
                if (!oldConfiguration.has(protocolVersion)) {
                    hasChanges = true;
                    ((ObjectNode) oldConfiguration).put(protocolVersion, MqttVersion.MQTT_3_1.name());
                }
                break;
            default:
                break;
        }
        return new TbPair<>(hasChanges, oldConfiguration);
    }

}

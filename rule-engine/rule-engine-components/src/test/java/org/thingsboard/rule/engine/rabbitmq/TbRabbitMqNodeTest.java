// SPDX-FileCopyrightText: Copyright The ThingsBoard Authors
// SPDX-FileCopyrightText: Modifications Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: Apache-2.0 AND BUSL-1.1
package org.thingsboard.rule.engine.rabbitmq;


import com.google.common.util.concurrent.Futures;
import com.google.common.util.concurrent.ListenableFuture;
import com.google.common.util.concurrent.SettableFuture;
import com.rabbitmq.client.AMQP;
import com.rabbitmq.client.Channel;
import com.rabbitmq.client.Connection;
import com.rabbitmq.client.ConnectionFactory;
import com.rabbitmq.client.MessageProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import org.thingsboard.common.util.JacksonUtil;
import org.thingsboard.common.util.ListeningExecutor;
import org.thingsboard.common.util.DirectListeningExecutor;
import org.thingsboard.rule.engine.api.TbContext;
import org.thingsboard.rule.engine.api.TbNodeConfiguration;
import org.thingsboard.rule.engine.api.TbNodeException;
import org.thingsboard.rule.engine.api.util.TbNodeUtils;
import org.thingsboard.server.common.data.StringUtils;
import org.thingsboard.server.common.data.id.DeviceId;
import org.thingsboard.server.common.data.msg.TbMsgType;
import org.thingsboard.server.common.data.msg.TbNodeConnectionType;
import org.thingsboard.server.common.msg.TbMsg;
import org.thingsboard.server.common.msg.TbMsgMetaData;

import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.mock;
import static org.mockito.BDDMockito.never;
import static org.mockito.BDDMockito.spy;
import static org.mockito.BDDMockito.then;
import static org.mockito.BDDMockito.times;
import static org.mockito.BDDMockito.willAnswer;
import static org.mockito.BDDMockito.willReturn;
import static org.thingsboard.rule.engine.util.InterruptedInitStep.hangUntilInterrupted;
import static org.thingsboard.rule.engine.util.InterruptedInitStep.interruptWhileBlocked;

@ExtendWith(MockitoExtension.class)
public class TbRabbitMqNodeTest {

    private final String supportedPropertiesStr = String.join(", ",
            "BASIC", "TEXT_PLAIN", "MINIMAL_BASIC", "MINIMAL_PERSISTENT_BASIC", "PERSISTENT_BASIC", "PERSISTENT_TEXT_PLAIN"
    );

    private final DeviceId DEVICE_ID = new DeviceId(UUID.fromString("b3d6f9dd-15cc-4e61-acc0-13197a090406"));
    private final ListeningExecutor executor = DirectListeningExecutor.INSTANCE;

    private TbRabbitMqNode node;
    private TbRabbitMqNodeConfiguration config;

    @Mock
    private TbContext ctxMock;
    @Mock
    private ConnectionFactory factoryMock;
    @Mock
    private Connection connectionMock;
    @Mock
    private Channel channelMock;

    @BeforeEach
    public void setUp() {
        node = spy(new TbRabbitMqNode());
        config = new TbRabbitMqNodeConfiguration().defaultConfiguration();
    }

    @Test
    public void verifyDefaultConfig() {
        assertThat(config.getExchangeNamePattern()).isEqualTo("");
        assertThat(config.getRoutingKeyPattern()).isEqualTo("");
        assertThat(config.getMessageProperties()).isNull();
        assertThat(config.getHost()).isNull();
        assertThat(config.getPort()).isEqualTo(ConnectionFactory.DEFAULT_AMQP_PORT);
        assertThat(config.getVirtualHost()).isEqualTo(ConnectionFactory.DEFAULT_VHOST);
        assertThat(config.getUsername()).isEqualTo(ConnectionFactory.DEFAULT_USER);
        assertThat(config.getPassword()).isEqualTo(ConnectionFactory.DEFAULT_PASS);
        assertThat(config.isAutomaticRecoveryEnabled()).isFalse();
        assertThat(config.getConnectionTimeout()).isEqualTo(ConnectionFactory.DEFAULT_CONNECTION_TIMEOUT);
        assertThat(config.getHandshakeTimeout()).isEqualTo(ConnectionFactory.DEFAULT_HANDSHAKE_TIMEOUT);
        assertThat(config.getClientProperties()).isEqualTo(Collections.emptyMap());
    }

    @Test
    public void verifyGetConnectionFactoryMethod() {
        ReflectionTestUtils.setField(node, "config", config);

        ConnectionFactory connectionFactory = node.getConnectionFactory();
        assertThat(connectionFactory).isNotNull();
        assertThat(connectionFactory.getHost()).isEqualTo(config.getHost());
        assertThat(connectionFactory.getPort()).isEqualTo(config.getPort());
        assertThat(connectionFactory.getVirtualHost()).isEqualTo(config.getVirtualHost());
        assertThat(connectionFactory.getUsername()).isEqualTo(config.getUsername());
        assertThat(connectionFactory.getPassword()).isEqualTo(config.getPassword());
        assertThat(connectionFactory.isAutomaticRecoveryEnabled()).isEqualTo(config.isAutomaticRecoveryEnabled());
        assertThat(connectionFactory.getConnectionTimeout()).isEqualTo(config.getConnectionTimeout());
        assertThat(connectionFactory.getHandshakeTimeout()).isEqualTo(config.getHandshakeTimeout());
        Map<String, Object> expectedClientProperties = new ConnectionFactory().getClientProperties();
        expectedClientProperties.putAll(config.getClientProperties());
        assertThat(connectionFactory.getClientProperties()).isEqualTo(expectedClientProperties);
    }

    @ParameterizedTest
    @MethodSource
    public void givenForceAckIsTrueAndExchangeNameAndRoutingKeyPatternsAndBasicProperties_whenOnMsg_thenPublishMsgAndEnqueueForTellNext(
            String exchangeNamePattern, String routingKeyPattern, String basicProperties, TbMsgMetaData metaData, String data
    ) throws Exception {
        config.setExchangeNamePattern(exchangeNamePattern);
        config.setRoutingKeyPattern(routingKeyPattern);
        config.setMessageProperties(basicProperties);

        given(ctxMock.isExternalNodeForceAck()).willReturn(true);
        mockOnInit();
        given(ctxMock.getExternalCallExecutor()).willReturn(executor);

        node.init(ctxMock, new TbNodeConfiguration(JacksonUtil.valueToTree(config)));
        TbMsg msg = TbMsg.newMsg()
                .type(TbMsgType.POST_TELEMETRY_REQUEST)
                .originator(DEVICE_ID)
                .copyMetaData(metaData)
                .data(data)
                .build();
        node.onMsg(ctxMock, msg);

        then(ctxMock).should().ack(msg);
        String exchangeName = TbNodeUtils.processPattern(exchangeNamePattern, msg);
        String routingKey = TbNodeUtils.processPattern(routingKeyPattern, msg);
        AMQP.BasicProperties properties = StringUtils.isNotEmpty(basicProperties) ? TbRabbitMqNode.convert(basicProperties) : null;
        then(channelMock).should().basicPublish(exchangeName, routingKey, properties, data.getBytes(StandardCharsets.UTF_8));
        ArgumentCaptor<TbMsg> actualMsg = ArgumentCaptor.forClass(TbMsg.class);
        then(ctxMock).should().enqueueForTellNext(actualMsg.capture(), eq(TbNodeConnectionType.SUCCESS));
        assertThat(actualMsg.getValue()).usingRecursiveComparison().ignoringFields("ctx").isEqualTo(msg);
    }

    private static Stream<Arguments> givenForceAckIsTrueAndExchangeNameAndRoutingKeyPatternsAndBasicProperties_whenOnMsg_thenPublishMsgAndEnqueueForTellNext() {
        return Stream.of(
                Arguments.of("topic_logs", "kern.critical", "", TbMsgMetaData.EMPTY, TbMsg.EMPTY_JSON_OBJECT),
                Arguments.of("${mdExchangeName}", "${mdRoutingKey}", "BASIC",
                        new TbMsgMetaData(Map.of("mdExchangeName", "md_topic_logs", "mdRoutingKey", "md.kern.critical")),
                        TbMsg.EMPTY_JSON_OBJECT),
                Arguments.of("$[msgExchangeName]", "$[msgRoutingKey]", "MINIMAL_PERSISTENT_BASIC",
                        TbMsgMetaData.EMPTY, "{\"msgExchangeName\":\"msg_topic_logs\",\"msgRoutingKey\":\"msg.kern.critical\"}")
        );
    }

    @Test
    public void givenForceAckIsFalseAndExchangeNameAndRoutingKeyPatternsAndBasicProperties_whenOnMsg_thenPublishMsgAndTellSuccess() throws Exception {
        given(ctxMock.isExternalNodeForceAck()).willReturn(false);
        mockOnInit();
        given(ctxMock.getExternalCallExecutor()).willReturn(executor);

        node.init(ctxMock, new TbNodeConfiguration(JacksonUtil.valueToTree(config)));
        TbMsg msg = TbMsg.newMsg()
                .type(TbMsgType.POST_TELEMETRY_REQUEST)
                .originator(DEVICE_ID)
                .copyMetaData(TbMsgMetaData.EMPTY)
                .data(TbMsg.EMPTY_JSON_OBJECT)
                .build();
        node.onMsg(ctxMock, msg);

        then(ctxMock).should(never()).ack(any(TbMsg.class));
        then(channelMock).should().basicPublish("", "", null, msg.getData().getBytes(StandardCharsets.UTF_8));
        ArgumentCaptor<TbMsg> actualMsg = ArgumentCaptor.forClass(TbMsg.class);
        then(ctxMock).should().tellSuccess(actualMsg.capture());
        assertThat(actualMsg.getValue()).usingRecursiveComparison().ignoringFields("ctx").isEqualTo(msg);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    public void givenForceAckAndErrorOccursDuringPublishing_whenOnMsg_thenVerifyTellFailure(boolean forceAck) throws Exception {
        given(ctxMock.isExternalNodeForceAck()).willReturn(forceAck);
        mockOnInit();
        ListeningExecutor listeningExecutor = mock(ListeningExecutor.class);
        given(ctxMock.getExternalCallExecutor()).willReturn(listeningExecutor);
        String errorMsg = "Something went wrong";
        ListenableFuture<TbMsg> failedFuture = Futures.immediateFailedFuture(new RuntimeException(errorMsg));
        willReturn(failedFuture).given(listeningExecutor).executeAsync(any(Callable.class));

        node.init(ctxMock, new TbNodeConfiguration(JacksonUtil.valueToTree(config)));
        TbMsgMetaData metaData = new TbMsgMetaData();
        TbMsg msg = TbMsg.newMsg()
                .type(TbMsgType.POST_TELEMETRY_REQUEST)
                .originator(DEVICE_ID)
                .copyMetaData(metaData)
                .data(TbMsg.EMPTY_JSON_OBJECT)
                .build();
        node.onMsg(ctxMock, msg);

        then(ctxMock).should(forceAck ? times(1) : never()).ack(any(TbMsg.class));
        ArgumentCaptor<TbMsg> actualMsg = ArgumentCaptor.forClass(TbMsg.class);
        ArgumentCaptor<Throwable> throwable = ArgumentCaptor.forClass(Throwable.class);
        Runnable verifyTellFailure = forceAck ?
                () -> then(ctxMock).should().enqueueForTellFailure(actualMsg.capture(), throwable.capture()) :
                () -> then(ctxMock).should().tellFailure(actualMsg.capture(), throwable.capture());
        verifyTellFailure.run();
        metaData.putValue("error", RuntimeException.class + ": " + errorMsg);
        TbMsg expectedMsg = msg.transform()
                .metaData(metaData)
                .build();
        assertThat(actualMsg.getValue()).usingRecursiveComparison().ignoringFields("ctx").isEqualTo(expectedMsg);
        assertThat(throwable.getValue()).isInstanceOf(RuntimeException.class).hasMessage(errorMsg);
    }

    @ParameterizedTest
    @MethodSource
    public void givenAMQPBasicPropertiesName_whenConvert_thenReturnAMQPBasicProperties(String name, AMQP.BasicProperties expectedBasicProperties) throws TbNodeException {
        AMQP.BasicProperties actualBasicProperties = TbRabbitMqNode.convert(name);
        assertThat(actualBasicProperties).isEqualTo(expectedBasicProperties);
    }

    private static Stream<Arguments> givenAMQPBasicPropertiesName_whenConvert_thenReturnAMQPBasicProperties() {
        return Stream.of(
                Arguments.of("BASIC", MessageProperties.BASIC),
                Arguments.of("TEXT_PLAIN", MessageProperties.TEXT_PLAIN),
                Arguments.of("MINIMAL_BASIC", MessageProperties.MINIMAL_BASIC),
                Arguments.of("MINIMAL_PERSISTENT_BASIC", MessageProperties.MINIMAL_PERSISTENT_BASIC),
                Arguments.of("PERSISTENT_BASIC", MessageProperties.PERSISTENT_BASIC),
                Arguments.of("PERSISTENT_TEXT_PLAIN", MessageProperties.PERSISTENT_TEXT_PLAIN)
        );
    }

    @ParameterizedTest
    @ValueSource(strings = {"Basic", "TEXT_plain", "minimal basic", "", "    "})
    public void givenUndefinedProperties_whenConvert_thenThrowsException(String name) {
        assertThatThrownBy(() -> TbRabbitMqNode.convert(name))
                .isInstanceOf(TbNodeException.class)
                .hasMessage("Undefined message properties type '" + name +
                        "'! Only " + supportedPropertiesStr + " message properties types are supported!");
    }

    @Test
    public void givenConnection_whenDestroy_thenShouldClose() throws IOException {
        ReflectionTestUtils.setField(node, "connection", connectionMock);
        node.destroy();
        then(connectionMock).should().close();
    }

    @Test
    public void givenConnectionIsNull_whenDestroy_thenVerifyNoInteractions() {
        node.destroy();
        then(connectionMock).shouldHaveNoInteractions();
    }

    @Test
    public void givenConnectInProgress_whenInitAsync_thenCompletesOnlyWhenConnected() throws Exception {
        willAnswer(invocation -> factoryMock).given(node).getConnectionFactory();
        given(factoryMock.newConnection()).willReturn(connectionMock);
        given(connectionMock.createChannel()).willReturn(channelMock);
        SettableFuture<Object> step = SettableFuture.create();
        ArgumentCaptor<Callable<Object>> connect = ArgumentCaptor.forClass(Callable.class);
        given(ctxMock.executeBlockingInit(connect.capture(), any())).willReturn(step);

        ListenableFuture<Void> init = node.initAsync(ctxMock, new TbNodeConfiguration(JacksonUtil.valueToTree(config)));

        // the connect runs on the init executor, not on the caller (the rule node's actor thread)
        then(factoryMock).should(never()).newConnection();
        assertThat(init.isDone()).isFalse();

        step.set(connect.getValue().call()); // the init executor runs it
        assertThat(init.isDone()).isTrue();
        init.get();
        assertThat(ReflectionTestUtils.getField(node, "connection")).isSameAs(connectionMock);
        assertThat(ReflectionTestUtils.getField(node, "channel")).isSameAs(channelMock);
    }

    @Test
    public void givenBrokerUnreachable_whenConnect_thenFailsRecoverably() throws Exception {
        willAnswer(invocation -> factoryMock).given(node).getConnectionFactory();
        given(factoryMock.newConnection()).willThrow(new IOException("Connection refused"));
        mockBlockingInitRunsInline();

        assertThatThrownBy(() -> node.init(ctxMock, new TbNodeConfiguration(JacksonUtil.valueToTree(config))))
                .isInstanceOf(TbNodeException.class)
                .hasMessage("java.io.IOException: Connection refused")
                .extracting(e -> ((TbNodeException) e).isUnrecoverable())
                .isEqualTo(false);
    }

    @Test
    public void givenChannelCreationFails_whenConnect_thenClosesTheConnection() throws Exception {
        willAnswer(invocation -> factoryMock).given(node).getConnectionFactory();
        given(factoryMock.newConnection()).willReturn(connectionMock);
        given(connectionMock.createChannel()).willThrow(new IOException("Channel limit reached"));
        mockBlockingInitRunsInline();

        assertThatThrownBy(() -> node.init(ctxMock, new TbNodeConfiguration(JacksonUtil.valueToTree(config))))
                .isInstanceOf(TbNodeException.class);
        then(connectionMock).should().close();
    }

    @Test
    public void givenConnectedAfterTheStartWasCancelled_whenDiscarded_thenClosesTheConnection() throws Exception {
        willAnswer(invocation -> factoryMock).given(node).getConnectionFactory();
        given(factoryMock.newConnection()).willReturn(connectionMock);
        given(connectionMock.createChannel()).willReturn(channelMock);
        ArgumentCaptor<Callable<Object>> connect = ArgumentCaptor.forClass(Callable.class);
        ArgumentCaptor<Consumer<Object>> onDiscard = ArgumentCaptor.forClass(Consumer.class);
        given(ctxMock.executeBlockingInit(connect.capture(), onDiscard.capture())).willReturn(SettableFuture.create());
        node.initAsync(ctxMock, new TbNodeConfiguration(JacksonUtil.valueToTree(config)));

        onDiscard.getValue().accept(connect.getValue().call()); // what the init executor does after a cancel

        then(connectionMock).should().close();
        assertThat(ReflectionTestUtils.getField(node, "connection")).isNull();
    }

    @Test
    public void givenConnectHangs_whenInterrupted_thenTheStepEnds() throws Exception {
        willAnswer(invocation -> factoryMock).given(node).getConnectionFactory();
        given(factoryMock.newConnection()).willAnswer(hangUntilInterrupted()); // a broker that doesn't answer
        ArgumentCaptor<Callable<Object>> connect = ArgumentCaptor.forClass(Callable.class);
        given(ctxMock.executeBlockingInit(connect.capture(), any())).willReturn(SettableFuture.create());
        node.initAsync(ctxMock, new TbNodeConfiguration(JacksonUtil.valueToTree(config)));

        // the init executor interrupts the step when the start is cancelled (timeout, update, stop)
        Throwable thrown = interruptWhileBlocked(connect.getValue());

        assertThat(thrown).isInstanceOf(TbNodeException.class).hasCauseInstanceOf(InterruptedException.class);
        assertThat(ReflectionTestUtils.getField(node, "connection")).isNull();
    }

    @Test
    public void givenChannelCreationHangs_whenInterrupted_thenTheStepEndsAndClosesTheConnection() throws Exception {
        willAnswer(invocation -> factoryMock).given(node).getConnectionFactory();
        given(factoryMock.newConnection()).willReturn(connectionMock);
        given(connectionMock.createChannel()).willAnswer(hangUntilInterrupted());
        ArgumentCaptor<Callable<Object>> connect = ArgumentCaptor.forClass(Callable.class);
        given(ctxMock.executeBlockingInit(connect.capture(), any())).willReturn(SettableFuture.create());
        node.initAsync(ctxMock, new TbNodeConfiguration(JacksonUtil.valueToTree(config)));

        Throwable thrown = interruptWhileBlocked(connect.getValue());

        assertThat(thrown).isInstanceOf(TbNodeException.class).hasCauseInstanceOf(InterruptedException.class);
        then(connectionMock).should().close(); // the connection it had opened is closed
    }

    @Test
    public void givenStartCancelledWhileConnecting_whenCancelled_thenClosesTheSocketItIsConnectingOn() throws Exception {
        ConnectionFactory factory = new ConnectionFactory();
        willAnswer(invocation -> factory).given(node).getConnectionFactory();
        given(ctxMock.executeBlockingInit(any(), any())).willReturn(SettableFuture.create());
        ListenableFuture<Void> init = node.initAsync(ctxMock, new TbNodeConfiguration(JacksonUtil.valueToTree(config)));
        Socket socket = mock(Socket.class);
        factory.getSocketConfigurator().configure(socket); // amqp-client configures the socket before connecting it

        init.cancel(false); // init timeout, update or stop: amqp-client's handshake wait ignores the interrupt

        then(socket).should().close(); // so the handshake fails at once and the step ends
    }

    @Test
    public void givenStartCancelledBeforeTheSocketIsCreated_whenSocketIsConfigured_thenClosesIt() throws Exception {
        ConnectionFactory factory = new ConnectionFactory();
        willAnswer(invocation -> factory).given(node).getConnectionFactory();
        given(ctxMock.executeBlockingInit(any(), any())).willReturn(SettableFuture.create());
        ListenableFuture<Void> init = node.initAsync(ctxMock, new TbNodeConfiguration(JacksonUtil.valueToTree(config)));

        init.cancel(false); // e.g. while the step resolves the broker's host name

        Socket socket = mock(Socket.class);
        factory.getSocketConfigurator().configure(socket); // the step goes on and creates its socket afterwards

        then(socket).should().close(); // so its handshake can't hold the step's permits
    }

    @Test
    public void givenStartCompleted_whenSocketsAreConfiguredLater_thenTheyAreNotTouched() throws Exception {
        ConnectionFactory factory = new ConnectionFactory();
        willAnswer(invocation -> factory).given(node).getConnectionFactory();
        SettableFuture<Object> step = SettableFuture.create();
        given(ctxMock.executeBlockingInit(any(), any())).willReturn(step);
        ListenableFuture<Void> init = node.initAsync(ctxMock, new TbNodeConfiguration(JacksonUtil.valueToTree(config)));
        Socket socket = mock(Socket.class);
        factory.getSocketConfigurator().configure(socket);

        step.set(ReflectionTestUtils.invokeMethod(TbRabbitMqNode.class, "connect", connectedFactory()));
        assertThat(init.isDone()).isTrue();
        init.cancel(false); // too late: the start completed
        factory.getSocketConfigurator().configure(mock(Socket.class)); // e.g. automatic recovery

        then(socket).should(never()).close();
    }

    private ConnectionFactory connectedFactory() throws IOException, TimeoutException {
        given(factoryMock.newConnection()).willReturn(connectionMock);
        given(connectionMock.createChannel()).willReturn(channelMock);
        return factoryMock;
    }

    private void mockOnInit() throws IOException, TimeoutException {
        willAnswer(invocation -> factoryMock).given(node).getConnectionFactory();
        given(factoryMock.newConnection()).willReturn(connectionMock);
        given(connectionMock.createChannel()).willReturn(channelMock);
        mockBlockingInitRunsInline();
    }

    // the init executor runs the blocking step at once, on the calling thread
    private void mockBlockingInitRunsInline() {
        given(ctxMock.executeBlockingInit(any(), any())).willAnswer(invocation -> {
            try {
                return Futures.immediateFuture(invocation.getArgument(0, Callable.class).call());
            } catch (Exception e) {
                return Futures.immediateFailedFuture(e);
            }
        });
    }

}

// SPDX-FileCopyrightText: Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: BUSL-1.1
package org.thingsboard.server.actors.ruleChain;

import com.google.common.util.concurrent.ListenableFuture;
import com.google.common.util.concurrent.SettableFuture;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;
import org.thingsboard.common.util.JacksonUtil;
import org.thingsboard.rule.engine.api.TbContext;
import org.thingsboard.rule.engine.api.TbNode;
import org.thingsboard.rule.engine.api.TbNodeConfiguration;
import org.thingsboard.rule.engine.api.TbNodeException;
import org.thingsboard.server.actors.ActorSystemContext;
import org.thingsboard.server.actors.TbActorCtx;
import org.thingsboard.server.common.data.id.RuleChainId;
import org.thingsboard.server.common.data.id.RuleNodeId;
import org.thingsboard.server.common.data.id.TenantId;
import org.thingsboard.server.common.data.plugin.ComponentLifecycleEvent;
import org.thingsboard.server.common.data.plugin.ComponentLifecycleState;
import org.thingsboard.server.common.data.rule.RuleNode;
import org.thingsboard.server.common.msg.TbActorMsg;
import org.thingsboard.server.common.msg.TbMsg;
import org.thingsboard.server.common.msg.notification.NotificationRuleProcessor;
import org.thingsboard.server.dao.rule.RuleChainService;
import org.thingsboard.server.service.component.ComponentDiscoveryService;
import org.thingsboard.server.service.executors.ExternalCallExecutorService;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * a rule node that initializes asynchronously (TbNode.initAsync) stays inactive until its initialization completes,
 * and the result is applied on the actor's thread through a RuleNodeInitResultMsg.
 */
class RuleNodeActorMessageProcessorAsyncInitTest {

    private static final TenantId TENANT_ID = TenantId.fromUUID(UUID.randomUUID());
    private static final RuleNodeId RULE_NODE_ID = new RuleNodeId(UUID.randomUUID());
    private static final long INIT_TIMEOUT_MS = 30000L;

    static final List<SettableFuture<Void>> inits = new CopyOnWriteArrayList<>();
    static final AtomicInteger destroyed = new AtomicInteger();
    static volatile String lastInitValue;

    private ActorSystemContext systemContext;
    private TbActorCtx selfActor;
    private RuleChainService ruleChainService;

    @BeforeEach
    void setUp() {
        inits.clear();
        destroyed.set(0);
        lastInitValue = null;

        systemContext = mock(ActorSystemContext.class);
        selfActor = mock(TbActorCtx.class);
        ruleChainService = mock(RuleChainService.class);
        when(ruleChainService.findRuleNodeById(TENANT_ID, RULE_NODE_ID)).thenReturn(ruleNodeWithConfig("initial"));
        ComponentDiscoveryService componentService = mock(ComponentDiscoveryService.class);
        when(componentService.getRuleNodeInfo(anyString())).thenReturn(Optional.empty());

        when(systemContext.getRuleChainService()).thenReturn(ruleChainService);
        when(systemContext.getComponentService()).thenReturn(componentService);
        when(systemContext.isRuleNodeInitRetryEnabled()).thenReturn(true);
        when(systemContext.getRuleNodeInitRetryInitialDelayMs()).thenReturn(5000L);
        when(systemContext.getRuleNodeInitRetryMaxDelayMs()).thenReturn(60000L);
        when(systemContext.getRuleNodeInitTimeoutMs()).thenReturn(INIT_TIMEOUT_MS);
        // destroys a cancelled start's node off the completing thread; run it inline in the tests
        ExternalCallExecutorService externalCallExecutor = mock(ExternalCallExecutorService.class);
        doAnswer(invocation -> {
            invocation.getArgument(0, Runnable.class).run();
            return null;
        }).when(externalCallExecutor).execute(any());
        when(systemContext.getExternalCallExecutorService()).thenReturn(externalCallExecutor);
    }

    @Test
    void nodeIsInactiveUntilItsInitCompletesAndTheResultIsAppliedOnTheActor() throws Exception {
        var processor = createProcessor();

        processor.start(null);

        assertThat(processor.isStartPending()).isTrue();
        assertNodeInactive(processor);
        verify(systemContext).scheduleMsgWithDelay(eq(selfActor), argThat(m -> isTimeoutOf(m, 1)), eq(INIT_TIMEOUT_MS));
        verify(selfActor, never()).tellWithHighPriority(any());

        inits.get(0).set(null); // e.g. the broker connection is established on a Netty thread
        RuleNodeInitResultMsg result = sentResult();
        assertThat(result.error()).isNull();
        assertNodeInactive(processor); // nothing changes until the actor processes the result

        processor.onInitResult(result);
        assertThat(stateOf(processor)).isEqualTo(ComponentLifecycleState.ACTIVE);
        assertThat(processor.isStartPending()).isFalse();

        processor.onInitResult(new RuleNodeInitResultMsg(1, new TimeoutException("late timeout")));
        assertThat(stateOf(processor)).isEqualTo(ComponentLifecycleState.ACTIVE); // the timeout of a finished start is ignored
        assertThat(destroyed.get()).isZero();
    }

    @Test
    void failedInitDestroysTheNodeAndIsRetried() throws Exception {
        var processor = createProcessor();
        processor.start(null);

        inits.get(0).setException(new TbNodeException("Connection refused"));
        RuleNodeInitResultMsg result = sentResult();

        assertThatThrownBy(() -> processor.onInitResult(result)).hasMessage("Connection refused");
        assertThat(destroyed.get()).isEqualTo(1); // it may have opened something before failing
        verify(systemContext).scheduleMsgWithDelay(selfActor, RuleNodeInitRetryMsg.INSTANCE, 5000L);
        assertNodeInactive(processor);

        processor.onInitRetryMsg();
        assertThat(inits).hasSize(2);
        assertThat(processor.isStartPending()).isTrue();
    }

    @Test
    void withRetriesDisabledAFailedAsyncStartGetsTheActorSystemPolicy() throws Exception {
        when(systemContext.isRuleNodeInitRetryEnabled()).thenReturn(false);
        when(systemContext.getMaxActorInitAttempts()).thenReturn(2);
        var processor = createProcessor();
        processor.start(null);

        inits.get(0).setException(new TbNodeException("Connection refused"));
        assertThatThrownBy(() -> processor.onInitResult(sentResult()));
        verify(systemContext).scheduleMsgWithDelay(selfActor, RuleNodeInitRetryMsg.INSTANCE, 5000L); // 5 s x attempt 1

        processor.onInitRetryMsg(); // attempt 2, the last one
        clearInvocations(systemContext, selfActor);
        inits.get(1).setException(new TbNodeException("Connection refused"));
        assertThatThrownBy(() -> processor.onInitResult(sentResult()));
        verify(systemContext, never()).scheduleMsgWithDelay(eq(selfActor), eq(RuleNodeInitRetryMsg.INSTANCE), anyLong());
        assertThat(processor.isInitRetryScheduled()).isFalse();
    }

    @Test
    void unrecoverableInitFailureIsNotRetried() throws Exception {
        var processor = createProcessor();
        processor.start(null);

        inits.get(0).setException(new TbNodeException("Invalid broker URL", true));

        assertThatThrownBy(() -> processor.onInitResult(sentResult())).isInstanceOf(TbNodeException.class);
        verify(systemContext, never()).scheduleMsgWithDelay(selfActor, RuleNodeInitRetryMsg.INSTANCE, 5000L);
        assertThat(processor.isInitRetryScheduled()).isFalse();
    }

    @Test
    void timeoutCancelsTheInitDestroysTheNodeAndRetries() throws Exception {
        var processor = createProcessor();
        processor.start(null);

        assertThatThrownBy(() -> processor.onInitResult(new RuleNodeInitResultMsg(1, new TimeoutException("init timeout"))))
                .isInstanceOf(TimeoutException.class);

        assertThat(inits.get(0).isCancelled()).isTrue();
        assertThat(destroyed.get()).isEqualTo(1);
        verify(systemContext).scheduleMsgWithDelay(selfActor, RuleNodeInitRetryMsg.INSTANCE, 5000L);

        // the cancellation also reaches the callback: its result belongs to a start that is already handled
        processor.onInitResult(sentResult());
        assertThat(destroyed.get()).isEqualTo(1);
        assertNodeInactive(processor);
    }

    @Test
    void timeoutIsCancelledWhenTheStartSucceeds() throws Exception {
        ScheduledFuture<?> timeout = scheduledTimeout();
        var processor = createProcessor();
        processor.start(null);

        inits.get(0).set(null);
        processor.onInitResult(sentResult());

        verify(timeout).cancel(false); // so it doesn't send a message that would only be ignored
    }

    @Test
    void timeoutIsCancelledWhenTheStartFails() throws Exception {
        ScheduledFuture<?> timeout = scheduledTimeout();
        var processor = createProcessor();
        processor.start(null);

        inits.get(0).setException(new RuntimeException("Connection refused"));
        assertThatThrownBy(() -> processor.onInitResult(sentResult())).hasMessage("Connection refused");

        verify(timeout).cancel(false);
    }

    @Test
    void timeoutIsCancelledWhenTheStartIsDropped() throws Exception {
        ScheduledFuture<?> timeout = scheduledTimeout();
        var processor = createProcessor();
        processor.start(null);

        processor.stop(null);

        verify(timeout).cancel(false);
    }

    @Test
    void updateWhileStartingReplacesTheStartAndDestroysTheOldNode() throws Exception {
        var processor = createProcessor();
        processor.start(null);
        SettableFuture<Void> firstInit = inits.get(0);

        when(ruleChainService.findRuleNodeById(TENANT_ID, RULE_NODE_ID)).thenReturn(ruleNodeWithConfig("updated"));
        processor.onUpdate(null);

        assertThat(firstInit.isCancelled()).isTrue();
        assertThat(destroyed.get()).isEqualTo(1);
        assertThat(inits).hasSize(2);
        assertThat(lastInitValue).isEqualTo("updated");

        clearInvocations(selfActor);
        processor.onInitResult(new RuleNodeInitResultMsg(1, null)); // a result of the replaced start
        assertNodeInactive(processor);

        inits.get(1).set(null);
        RuleNodeInitResultMsg result = sentResult();
        assertThat(result.generation()).isEqualTo(2);
        processor.onInitResult(result);
        assertThat(stateOf(processor)).isEqualTo(ComponentLifecycleState.ACTIVE);
    }

    @Test
    void stopWhileStartingDestroysTheNodeOnceItsInitEnds() throws Exception {
        var processor = createProcessor();
        processor.start(null);

        processor.stop(null);

        assertThat(inits.get(0).isCancelled()).isTrue();
        assertThat(destroyed.get()).isEqualTo(1);
        assertThat(processor.isStartPending()).isFalse();
    }

    @Test
    void actorRecordsStartedOnlyWhenTheAsyncInitCompletes() throws Exception {
        when(systemContext.getNotificationRuleProcessor()).thenReturn(mock(NotificationRuleProcessor.class));
        var actor = createActor();

        actor.init(selfActor);
        verify(systemContext, never()).persistLifecycleEvent(any(), any(), any(), any());

        inits.get(0).set(null);
        actor.process(sentResult());

        verify(systemContext).persistLifecycleEvent(TENANT_ID, RULE_NODE_ID, ComponentLifecycleEvent.STARTED, null);
        var processor = (RuleNodeActorMessageProcessor) ReflectionTestUtils.getField(actor, "processor");
        assertThat(stateOf(processor)).isEqualTo(ComponentLifecycleState.ACTIVE);
    }

    @Test
    void actorRecordsTheFailureOfAnAsyncInit() throws Exception {
        when(systemContext.getNotificationRuleProcessor()).thenReturn(mock(NotificationRuleProcessor.class));
        var actor = createActor();
        actor.init(selfActor);

        TbNodeException failure = new TbNodeException("Connection refused");
        inits.get(0).setException(failure);
        actor.process(sentResult());

        verify(systemContext).persistLifecycleEvent(TENANT_ID, RULE_NODE_ID, ComponentLifecycleEvent.STARTED, failure);
        verify(systemContext).scheduleMsgWithDelay(selfActor, RuleNodeInitRetryMsg.INSTANCE, 5000L);
    }

    private ScheduledFuture<?> scheduledTimeout() {
        ScheduledFuture<?> timeout = mock(ScheduledFuture.class);
        doReturn(timeout).when(systemContext).scheduleMsgWithDelay(eq(selfActor), argThat(m -> isTimeoutOf(m, 1)), eq(INIT_TIMEOUT_MS));
        return timeout;
    }

    private RuleNodeInitResultMsg sentResult() {
        ArgumentCaptor<TbActorMsg> captor = ArgumentCaptor.forClass(TbActorMsg.class);
        verify(selfActor, org.mockito.Mockito.atLeastOnce()).tellWithHighPriority(captor.capture());
        return (RuleNodeInitResultMsg) captor.getValue();
    }

    private static boolean isTimeoutOf(TbActorMsg msg, int generation) {
        return msg instanceof RuleNodeInitResultMsg result && result.generation() == generation
                && result.error() instanceof TimeoutException;
    }

    private RuleNodeActorMessageProcessor createProcessor() {
        return new RuleNodeActorMessageProcessor(TENANT_ID, "Test Rule Chain", RULE_NODE_ID, systemContext, selfActor);
    }

    private RuleNodeActor createActor() {
        return (RuleNodeActor) new RuleNodeActor.ActorCreator(systemContext, TENANT_ID, new RuleChainId(UUID.randomUUID()),
                "Test Rule Chain", RULE_NODE_ID).createActor();
    }

    private static RuleNode ruleNodeWithConfig(String value) {
        RuleNode ruleNode = new RuleNode(RULE_NODE_ID);
        ruleNode.setName("MQTT publisher");
        ruleNode.setType(AsyncInitNode.class.getName());
        ruleNode.setConfiguration(JacksonUtil.newObjectNode().put("value", value));
        ruleNode.setSingletonMode(false);
        return ruleNode;
    }

    private static void assertNodeInactive(RuleNodeActorMessageProcessor processor) {
        assertThat(stateOf(processor)).isNotEqualTo(ComponentLifecycleState.ACTIVE);
    }

    private static ComponentLifecycleState stateOf(RuleNodeActorMessageProcessor processor) {
        return (ComponentLifecycleState) ReflectionTestUtils.getField(processor, "state");
    }

    public static class AsyncInitNode implements TbNode {

        @Override
        public void init(TbContext ctx, TbNodeConfiguration configuration) {
            throw new UnsupportedOperationException("initAsync is used instead");
        }

        @Override
        public ListenableFuture<Void> initAsync(TbContext ctx, TbNodeConfiguration configuration) {
            lastInitValue = configuration.getData().get("value").asText();
            SettableFuture<Void> init = SettableFuture.create();
            inits.add(init);
            return init;
        }

        @Override
        public void onMsg(TbContext ctx, TbMsg msg) {
        }

        @Override
        public void destroy() {
            destroyed.incrementAndGet();
        }
    }

}

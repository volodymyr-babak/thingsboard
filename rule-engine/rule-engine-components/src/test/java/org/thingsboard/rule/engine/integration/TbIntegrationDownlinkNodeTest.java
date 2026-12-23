// SPDX-FileCopyrightText: Copyright ThingsBoard, Inc.
// SPDX-License-Identifier: BUSL-1.1
package org.thingsboard.rule.engine.integration;

import com.google.common.util.concurrent.Futures;
import com.google.common.util.concurrent.ListenableFuture;
import com.google.common.util.concurrent.SettableFuture;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import org.thingsboard.common.util.JacksonUtil;
import org.thingsboard.rule.engine.api.TbContext;
import org.thingsboard.rule.engine.api.TbNodeConfiguration;
import org.thingsboard.rule.engine.api.TbNodeException;
import org.thingsboard.rule.engine.api.TbPeContext;
import org.thingsboard.server.common.data.id.IntegrationId;
import org.thingsboard.server.common.data.id.TenantId;
import org.thingsboard.server.common.data.integration.Integration;
import org.thingsboard.server.dao.integration.IntegrationService;

import java.util.UUID;
import java.util.concurrent.Callable;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.then;
import static org.mockito.Mockito.never;
import static org.thingsboard.rule.engine.util.InterruptedInitStep.hangUntilInterrupted;
import static org.thingsboard.rule.engine.util.InterruptedInitStep.interruptWhileBlocked;

@ExtendWith(MockitoExtension.class)
class TbIntegrationDownlinkNodeTest {

    private static final TenantId TENANT_ID = TenantId.fromUUID(UUID.fromString("7a3c1e5b-2d4f-4a6b-9c8d-0e1f2a3b4c5d"));
    private static final IntegrationId INTEGRATION_ID = new IntegrationId(UUID.fromString("1b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9"));

    @Mock
    private TbContext ctxMock;
    @Mock
    private TbPeContext peContextMock;
    @Mock
    private IntegrationService integrationServiceMock;

    private TbIntegrationDownlinkNode node;
    private TbIntegrationDownlinkConfiguration config;

    @BeforeEach
    void setUp() {
        node = new TbIntegrationDownlinkNode();
        config = new TbIntegrationDownlinkConfiguration().defaultConfiguration();
        config.setIntegrationId(INTEGRATION_ID.getId());
    }

    @Test
    void givenIntegrationOfTheTenant_whenInit_thenLoadsIt() throws Exception {
        mockIntegrationLookup();
        mockBlockingInitRunsInline();
        given(integrationServiceMock.findIntegrationById(TENANT_ID, INTEGRATION_ID)).willReturn(integration(TENANT_ID));

        node.init(ctxMock, configuration());

        assertThat(ReflectionTestUtils.getField(node, "integrationId")).isEqualTo(INTEGRATION_ID);
    }

    @Test
    void givenNoIntegrationId_whenInit_thenFails() {
        mockBlockingInitRunsInline();
        config.setIntegrationId(null);

        assertThatThrownBy(() -> node.init(ctxMock, configuration()))
                .isInstanceOf(TbNodeException.class)
                .hasMessage("Integration id is not set in the rule node configuration!");
    }

    @Test
    void givenIntegrationNotFound_whenInit_thenFails() {
        mockIntegrationLookup();
        mockBlockingInitRunsInline();

        assertThatThrownBy(() -> node.init(ctxMock, configuration()))
                .isInstanceOf(TbNodeException.class)
                .hasMessage("Integration with ID [" + INTEGRATION_ID + "] not found!");
    }

    @Test
    void givenIntegrationOfAnotherTenant_whenInit_thenFails() {
        mockIntegrationLookup();
        mockBlockingInitRunsInline();
        given(integrationServiceMock.findIntegrationById(TENANT_ID, INTEGRATION_ID))
                .willReturn(integration(TenantId.fromUUID(UUID.randomUUID())));

        assertThatThrownBy(() -> node.init(ctxMock, configuration()))
                .isInstanceOf(TbNodeException.class)
                .hasMessage("Integration with ID [" + INTEGRATION_ID + "] belongs to different tenant!");
    }

    @Test
    void givenInitAsync_whenCalled_thenLooksUpTheIntegrationOnTheInitExecutorNotOnTheCaller() throws Exception {
        mockIntegrationLookup();
        given(integrationServiceMock.findIntegrationById(TENANT_ID, INTEGRATION_ID)).willReturn(integration(TENANT_ID));
        SettableFuture<Object> step = SettableFuture.create();
        ArgumentCaptor<Callable<Object>> lookup = ArgumentCaptor.forClass(Callable.class);
        given(ctxMock.executeBlockingInit(lookup.capture(), any())).willReturn(step);

        ListenableFuture<Void> init = node.initAsync(ctxMock, configuration());

        // the caller (the rule node's actor thread) doesn't touch the database
        then(integrationServiceMock).should(never()).findIntegrationById(any(), any());
        assertThat(init.isDone()).isFalse();

        step.set(lookup.getValue().call()); // what the init executor does
        assertThat(init.isDone()).isTrue();
        assertThat(ReflectionTestUtils.getField(node, "integrationId")).isEqualTo(INTEGRATION_ID);
    }

    @Test
    void givenIntegrationLookupHangs_whenInterrupted_thenTheStepEnds() throws Exception {
        mockIntegrationLookup();
        given(integrationServiceMock.findIntegrationById(TENANT_ID, INTEGRATION_ID)).willAnswer(hangUntilInterrupted()); // e.g. the database doesn't answer
        ArgumentCaptor<Callable<Object>> lookup = ArgumentCaptor.forClass(Callable.class);
        given(ctxMock.executeBlockingInit(lookup.capture(), any())).willReturn(SettableFuture.create());
        node.initAsync(ctxMock, configuration());

        // the init executor interrupts the step when the start is cancelled (timeout, update, stop)
        Throwable thrown = interruptWhileBlocked(lookup.getValue());

        assertThat(thrown).isInstanceOf(InterruptedException.class);
    }

    private TbNodeConfiguration configuration() {
        return new TbNodeConfiguration(JacksonUtil.valueToTree(config));
    }

    private void mockIntegrationLookup() {
        given(ctxMock.getTenantId()).willReturn(TENANT_ID);
        given(ctxMock.getPeContext()).willReturn(peContextMock);
        given(peContextMock.getIntegrationService()).willReturn(integrationServiceMock);
    }

    // the rule node init executor runs the blocking init step at once, on the calling thread
    private void mockBlockingInitRunsInline() {
        given(ctxMock.executeBlockingInit(any(), any())).willAnswer(invocation -> {
            try {
                return Futures.immediateFuture(invocation.getArgument(0, Callable.class).call());
            } catch (Exception e) {
                return Futures.immediateFailedFuture(e);
            }
        });
    }

    private static Integration integration(TenantId tenantId) {
        Integration integration = new Integration();
        integration.setId(INTEGRATION_ID);
        integration.setTenantId(tenantId);
        return integration;
    }

}

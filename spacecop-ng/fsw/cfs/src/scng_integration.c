// SpaceCOP-NG — integration shim (implementation)
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "scng_integration.h"
#include "scng_tables.h"
#include "scng_selfprotect.h"
#include "scng_observer.h"
#include "scng_envelope.h"
#include "scng_invariant.h"
#include "scng_provenance.h"

static CFE_SB_PipeId_t   g_observe_pipe;
static CFE_ES_TaskId_t   g_selfprotect_task;
#define SCNG_L0_STACK_SIZE 8192

int32 SCNG_Init(CFE_SB_PipeId_t observe_pipe, uint32 *run_status)
{
    int32 status;

    g_observe_pipe = observe_pipe;

    /* Bind detection policy (bottom-up): provenance -> invariant -> envelope. */
    SCNG_Prov_Init();
    SCNG_Invariant_Init(&SCNG_InvariantTable);
    SCNG_Envelope_Init(&SCNG_EnvelopeTable);

    /* L0 self-protect must know the tables (for the integrity hash), the
       intended subscription set (for the audit), the observe pipe, and the
       run-status flag (for the shared run loop). */
    SCNG_SelfProtect_Init(&SCNG_EnvelopeTable, &SCNG_InvariantTable,
                          SCNG_MonitoredMids, SCNG_MonitoredMidsCount);
    SCNG_SelfProtect_RegisterPipe(observe_pipe);
    SCNG_SelfProtect_SetRunStatus(run_status);

    /* L1 total-bus observation: subscribe to the full command MID space. */
    SCNG_Observer_Init(SCNG_MonitoredMids, SCNG_MonitoredMidsCount, observe_pipe);

    /* L0 runs in its own task so the dead-man's switch keeps beating even if
       the observer task blocks. */
    status = CFE_ES_CreateChildTask(&g_selfprotect_task, "SCNG_L0",
                                    SCNG_SelfProtect_Task,
                                    CFE_ES_TASK_STACK_ALLOCATE,
                                    SCNG_L0_STACK_SIZE,
                                    200, 0);
    if (status != CFE_SUCCESS) {
        CFE_EVS_SendEvent(9300, CFE_EVS_EventType_ERROR,
                          "SCNG: failed to create L0 task (%ld)", (long)status);
    }

    CFE_EVS_SendEvent(9301, CFE_EVS_EventType_INFORMATION,
                      "SpaceCOP-NG up: L0 self-protect + L1-L4 detection active");
    return CFE_SUCCESS;
}

void SCNG_ObserverTask(void)
{
    (void)CFE_EVS_Register(NULL, 0, CFE_EVS_EventFilter_BINARY);
    /* The observer blocks on the pipe; the shared run-status is honored by the
       baseline run loop that owns this task (RunCmdTable replacement). */
    for (;;) {
        SCNG_Observer_ServiceOnce(g_observe_pipe);
    }
}

// SpaceCOP-NG — standalone cFS app entry point (implementation)
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "cfe.h"
#include "scng_app.h"
#include "scng_integration.h"
#include "scng_observer.h"

#define SCNG_OBS_PIPE_DEPTH 32

static uint32           g_RunStatus   = CFE_ES_RunStatus_APP_RUN;
static CFE_SB_PipeId_t  g_ObservePipe = CFE_SB_INVALID_PIPE;

void SCNG_AppMain(void)
{
    int32 status;

    /* Register with Event Services so our alerts (Channel 1) work. */
    status = CFE_EVS_Register(NULL, 0, CFE_EVS_EventFilter_BINARY);
    if (status != CFE_SUCCESS) {
        CFE_ES_WriteToSysLog("SPACECOP_NG: EVS register failed (0x%08X)\n",
                             (unsigned int)status);
    }

    /* Observation pipe — L1 subscribes the full command MID space onto this. */
    status = CFE_SB_CreatePipe(&g_ObservePipe, SCNG_OBS_PIPE_DEPTH, "SCNG_OBS_PIPE");
    if (status != CFE_SUCCESS) {
        CFE_ES_WriteToSysLog("SPACECOP_NG: CreatePipe failed (0x%08X)\n",
                             (unsigned int)status);
        g_RunStatus = CFE_ES_RunStatus_APP_ERROR;
    }

    /* Stand up L0-L4 and create the L0 dead-man's-switch child task. */
    if (g_RunStatus == CFE_ES_RunStatus_APP_RUN) {
        SCNG_Init(g_ObservePipe, &g_RunStatus);
        CFE_EVS_SendEvent(9400, CFE_EVS_EventType_INFORMATION,
                          "SpaceCOP-NG started: L0 self-protect + L1-L4 detection active");
    }

    /* Main loop IS the L1 observer: block for each SB message, run the pipeline. */
    while (CFE_ES_RunLoop(&g_RunStatus) == true) {
        SCNG_Observer_ServiceOnce(g_ObservePipe);
    }

    CFE_ES_ExitApp(g_RunStatus);
}

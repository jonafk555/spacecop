// SpaceCOP-NG — integration shim
// SPDX-License-Identifier: LGPL-3.0-or-later
//
// scng_integration.h — one call to stand up all NG layers inside the existing
// SpaceCOP app, plus the two child-task bodies to register.
//
// See README.md "Integration" for the ~15-line diff to spacecop_app.c.

#ifndef SCNG_INTEGRATION_H
#define SCNG_INTEGRATION_H

#include "scng_common.h"

/* Initialise L0-L4 and create the L0 self-protect child task.
   observe_pipe: an SB pipe the caller created for NG observation (may be the
   baseline MonitorCmdPipe or a dedicated one).
   run_status:   address of the app's CFE run-status flag (shared run loop). */
int32 SCNG_Init(CFE_SB_PipeId_t observe_pipe, uint32 *run_status);

/* Child-task body: blocks on the observe pipe and runs the NG pipeline.
   Register this with CFE_ES_CreateChildTask (replaces baseline RunCmdTable). */
void  SCNG_ObserverTask(void);

#endif /* SCNG_INTEGRATION_H */

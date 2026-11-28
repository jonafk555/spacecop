// SpaceCOP-NG — L4: Command Provenance & Anti-Replay
// SPDX-License-Identifier: LGPL-3.0-or-later
//
// scng_provenance.h
//
// CI_LAB accepts unauthenticated commands and CCSDS carries only a 1-byte XOR
// checksum, not a MAC — so the baseline cannot tell an operator's command from
// an injected one, and relies on ML (UACE-7/9) to spot replays, which is blind
// if the ML process is down.
//
// L4 adds behavioral command authentication without touching the protocol:
//   * Per-APID CCSDS sequence-count continuity — a duplicate count is a replay
//     (POC-18), a backward jump is a rollback, large gaps are losses/spoofing.
//   * Contact-window gating — a command arriving while no scheduled ground pass
//     is open is tagged as an unexpected source; the envelope's allowed_source
//     constraint then denies the privileged ones.
// It runs first in the pipeline so it can stamp cmd->source for L2/L3.

#ifndef SCNG_PROVENANCE_H
#define SCNG_PROVENANCE_H

#include "scng_common.h"

void SCNG_Prov_Init(void);

/* Classify provenance for one command: set cmd->source, and alert on replay /
   rollback / out-of-contact arrival. Non-const: it stamps cmd->source. */
void SCNG_Prov_OnCommand(SCNG_Command_t *cmd);

#endif /* SCNG_PROVENANCE_H */

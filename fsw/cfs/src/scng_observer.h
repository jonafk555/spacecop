// SpaceCOP-NG — L1: Total Bus Mediation
// SPDX-License-Identifier: LGPL-3.0-or-later
//
// scng_observer.h
//
// The baseline subscribes to SB only for the MIDs listed in its command-monitor
// table (spacecop_app.c:626). Anything not enumerated is never observed, and the
// subscription can be torn down (POC-31) with no signal.
//
// L1 replaces per-entry subscription with *default-observe-everything*: it
// subscribes to the full set of command MIDs the vehicle accepts, decodes each
// message once, and fans it out to L4 (provenance) → L2 (envelope) → L3
// (invariant). It also exposes a subscription audit so L0 can detect and heal a
// torn-down route.
//
// The strongest form of L1 is a hook in the cFE core SB transmit path, which an
// attacker cannot escape by unsubscribing. That requires modifying cFE core and
// is out of scope for an app-level module; this file implements the app-level
// realization (enumerated-all subscription + 1 Hz defensive re-subscribe).

#ifndef SCNG_OBSERVER_H
#define SCNG_OBSERVER_H

#include "scng_common.h"

/* Subscribe to every monitored command MID on the given pipe. */
int32 SCNG_Observer_Init(const uint16_t *monitored_mids, uint16_t n_mids,
                         CFE_SB_PipeId_t pipe);

/* Block for the next SB message and run it through the full NG pipeline.
   Mirrors the baseline RunCmdTable loop body; call repeatedly from a task. */
void  SCNG_Observer_ServiceOnce(CFE_SB_PipeId_t pipe);

/* Decode a raw SB buffer into an SCNG_Command_t and dispatch to L4/L2/L3.
   Separated out so it can be unit-tested with synthetic buffers. */
void  SCNG_Observer_Dispatch(CFE_SB_Buffer_t *buf);

/* Audit: return the number of intended MIDs whose subscription could not be
   confirmed/restored. Used by L0's dead-man's-switch cycle. */
uint16_t SCNG_Observer_VerifySubscriptions(CFE_SB_PipeId_t pipe,
                                           const uint16_t *mids, uint16_t n);

/* Defensively (re)subscribe all intended MIDs — idempotent, heals POC-31. */
void  SCNG_Observer_Resubscribe(CFE_SB_PipeId_t pipe,
                                const uint16_t *mids, uint16_t n);

#endif /* SCNG_OBSERVER_H */

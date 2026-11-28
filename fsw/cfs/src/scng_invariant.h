// SpaceCOP-NG — L3: Stateful Invariant & Sequence Engine
// SPDX-License-Identifier: LGPL-3.0-or-later
//
// scng_invariant.h
//
// Many attacks are individually-legal commands in an illegal order or state.
// The baseline cannot see these: its Rule struct has cmd_mid/cmd_code fields for
// RULE_ON_COMMAND, but the README admits that mode is "not implemented yet".
//
// L3 implements command-triggered evaluation plus two things the baseline lacks:
//   * System invariants — conditions that must always hold regardless of which
//     command caused the violation, e.g. "no memory write while checksumming is
//     disabled" (the POC-29 evasion pattern), or "cumulative time drift bounded"
//     (the POC-38 micro-increment bypass).
//   * Sequence detection — an ordered set of commands within a time window that
//     together constitute an attack even if each step is allowed, e.g. the
//     3-step anti-IDS kill chain (SB route cut -> EVS silence -> sensitive op).
//
// L3 also owns the authoritative system-state mask that L2 consults. Crucially,
// CONTACT / MAINTENANCE are set by the ground out-of-band (schedule / authorized
// maintenance), NOT by any injectable command — so an attacker cannot forge the
// state that would unlock ES/MM/TBL in the envelope.

#ifndef SCNG_INVARIANT_H
#define SCNG_INVARIANT_H

#include "scng_common.h"

void SCNG_Invariant_Init(const SCNG_InvariantTable_t *tbl);

/* Evaluate every invariant against one observed command, and update tracked
   system state (CS enabled/disabled, time drift, sequence progress). */
void SCNG_Invariant_OnCommand(const SCNG_Command_t *cmd);

/* Authoritative current system-state mask (read by L2 envelope checks). */
SCNG_StateMask_t SCNG_Invariant_GetState(void);

/* Ground-driven state control (contact window open/close, maintenance
   authorize/deauthorize). Called from ground-command handling, never derivable
   from an injectable uplink command. */
void SCNG_Invariant_SetState(SCNG_StateMask_t set_bits, SCNG_StateMask_t clear_bits);

#endif /* SCNG_INVARIANT_H */

// SpaceCOP-NG — L2: Positive Security Model (Command Envelope)
// SPDX-License-Identifier: LGPL-3.0-or-later
//
// scng_envelope.h
//
// The baseline command monitor is a *blocklist*: 9 (MID,CC) pairs it will react
// to; everything else is invisible. That can never keep up with the attack
// surface. L2 inverts it into a *positive security model*: the envelope table
// enumerates the small, well-defined set of LEGITIMATE commands, with their
// valid parameter ranges, rate ceilings, permitted system states, and permitted
// uplink sources. Anything that does not match a legitimate entry — an unknown
// CC, an out-of-range parameter, a command in the wrong state, a replay from the
// wrong source, a malformed length — is DENIED by default.
//
// Why this is the key to "catch unknown attacks": you no longer enumerate every
// attack; you enumerate the (small) legitimate operating envelope once. Attacks
// that don't exist yet still fall outside it. Spacecraft command sets are small
// and specified, so this is tractable here in a way it never is in IT.

#ifndef SCNG_ENVELOPE_H
#define SCNG_ENVELOPE_H

#include "scng_common.h"

/* Bind the loaded envelope table. */
void SCNG_Envelope_Init(const SCNG_EnvelopeTable_t *tbl);

/* Evaluate one command against the envelope. Returns SCNG_ALLOW only if a
   matching legitimate entry exists AND every constraint is satisfied. */
SCNG_Verdict_t SCNG_Envelope_Check(const SCNG_Command_t *cmd);

#endif /* SCNG_ENVELOPE_H */

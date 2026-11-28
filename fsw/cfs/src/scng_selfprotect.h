// SpaceCOP-NG — L0: Anti-Blinding Foundation
// SPDX-License-Identifier: LGPL-3.0-or-later
//
// scng_selfprotect.h
//
// L0 makes the IDS un-blindable. The baseline can be silenced three ways —
// EVS disable (POC-25), SB route teardown (POC-31), and MM overwrite of its own
// tables (POC-26) — none of which produce any signal. L0 inverts that: making
// SpaceCOP silent becomes the *loudest* possible alert.
//
// Four mechanisms:
//   1. Dead-man's-switch heartbeat — a monotonic, keyed-checksummed liveness
//      beacon the ground expects every period. Gap / rollback / bad-MAC at the
//      ground = "IDS compromised". The attacker cannot forge continuation after
//      killing the task because the per-beat MAC chains a boot-time secret.
//   2. Subscription self-audit — verifies the observer's SB subscriptions are
//      still present; re-subscribes and alerts if any were torn down (POC-31).
//   3. Self-integrity hash — hashes the immutable NG policy tables (envelope +
//      invariants) every cycle against a golden value captured at init; a
//      mismatch means someone (e.g. MM POKE) rewrote detection state in memory
//      (POC-26-vs-IDS). Runtime counters are deliberately excluded.
//   4. Multi-channel alert egress — every alert goes out on EVS *and* a
//      dedicated TLM MID *and* an append-only, hash-chained on-disk log, so
//      cutting any single channel (POC-25) cannot suppress it.

#ifndef SCNG_SELFPROTECT_H
#define SCNG_SELFPROTECT_H

#include "scng_common.h"

/* Heartbeat beacon published on SCNG_MID_HEARTBEAT_TLM. */
typedef struct {
    uint32_t magic;          /* 0x5343_4E47 "SCNG" — frame marker                   */
    uint32_t sequence;       /* monotonic; a gap or rollback at ground = tamper     */
    uint32_t uptime_s;
    uint32_t alerts_total;   /* running alert count, so a reset is visible          */
    uint32_t tables_hash;    /* current self-integrity hash of detection tables     */
    uint8_t  subs_ok;        /* 1 = all intended subscriptions verified present     */
    uint8_t  evs_ok;         /* 1 = our EVS output believed enabled                 */
    uint8_t  integrity_ok;   /* 1 = tables_hash matches golden                      */
    uint8_t  reserved;
    uint32_t mac;            /* keyed MAC over all preceding fields + boot secret   */
} SCNG_Heartbeat_t;

/* Initialise L0: capture golden table hash, derive the boot secret, open the
   tamper-evident log, and record which MIDs the observer intends to hold. */
int32 SCNG_SelfProtect_Init(const SCNG_EnvelopeTable_t *env,
                            const SCNG_InvariantTable_t *inv,
                            const uint16_t *monitored_mids,
                            uint16_t n_monitored_mids);

/* L0 child-task body — run as its own task at a fixed cadence (e.g. 1 Hz).
   Each cycle: emit heartbeat, audit subscriptions, verify EVS, re-check
   self-integrity. This is the dead-man's switch: if the task dies, the ground
   stops seeing beacons. */
void SCNG_SelfProtect_Task(void);

/* Multi-channel alert egress. ALL SpaceCOP-NG alerts route through here so that
   no single suppressed channel can hide a detection. */
void SCNG_Alert(SCNG_Severity_t sev, const char *iob_id, const char *msg);

/* Channel 2 helper — dedicated alert telemetry, independent of EVS. */
void SCNG_SelfProtect_SendAlertTlm(SCNG_Severity_t sev, const char *iob_id, const char *text);

/* The L0 task needs the app's run-status flag to share the cFE run loop.
   The integration layer calls this once before creating the task. */
void SCNG_SelfProtect_SetRunStatus(uint32 *run_status);

/* Recompute the self-integrity hash over the detection tables + counters.
   Exposed so the observer loop can also spot-check between L0 cycles. */
uint32_t SCNG_SelfHash(void);

/* Called by L1 when it (re)subscribes, so L0 knows the intended subscription
   set to audit against. */
void SCNG_SelfProtect_RegisterPipe(CFE_SB_PipeId_t pipe);

#endif /* SCNG_SELFPROTECT_H */

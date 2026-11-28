// SpaceCOP-NG — L2: Positive Security Model (implementation)
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "scng_envelope.h"
#include "scng_invariant.h"   /* SCNG_Invariant_GetState — current system state */
#include <string.h>

static const SCNG_EnvelopeTable_t *g_tbl = NULL;

/* Per-entry sliding 1-second rate window. */
static uint32_t g_rate_sec[SCNG_MAX_ENVELOPE];
static uint16_t g_rate_cnt[SCNG_MAX_ENVELOPE];

void SCNG_Envelope_Init(const SCNG_EnvelopeTable_t *tbl)
{
    g_tbl = tbl;
    memset(g_rate_sec, 0, sizeof g_rate_sec);
    memset(g_rate_cnt, 0, sizeof g_rate_cnt);
}

/* Decode one payload field. Byte order is mission-defined; the PoC target
   (NOS3 on x86) uses host little-endian packed payloads, which is what we read
   here. Adjust for a big-endian mission. */
static int64_t read_param(const uint8_t *p, const SCNG_ParamSpec_t *spec, uint16_t payload_len)
{
    uint32_t raw = 0;
    uint8_t  width = (spec->type == SCNG_PT_U8) ? 1 :
                     (spec->type == SCNG_PT_U16) ? 2 : 4;
    if ((uint32_t)spec->offset + width > payload_len) {
        /* Field falls outside the actual payload — treat as a violation by
           returning an out-of-range sentinel the caller will reject. */
        return INT64_MIN;
    }
    memcpy(&raw, p + spec->offset, width);
    if (spec->type == SCNG_PT_I32) return (int64_t)(int32_t)raw;
    return (int64_t)raw;
}

static bool mid_cc_match(const SCNG_EnvelopeEntry_t *e, const SCNG_Command_t *c)
{
    if (!e->in_use) return false;
    if (e->mid != c->mid_val) return false;
    if (e->cmd_any) return true;
    return (e->cmd_code == c->cmd_code);
}

SCNG_Verdict_t SCNG_Envelope_Check(const SCNG_Command_t *cmd)
{
    uint16_t i;
    SCNG_StateMask_t state;

    if (g_tbl == NULL) return SCNG_ALLOW;  /* not configured -> fail open (logged at init) */

    state = SCNG_Invariant_GetState();

    for (i = 0; i < g_tbl->count && i < SCNG_MAX_ENVELOPE; i++) {
        const SCNG_EnvelopeEntry_t *e = &g_tbl->entries[i];
        if (!mid_cc_match(e, cmd)) continue;

        /* --- a matching legitimate entry exists; now enforce its constraints --- */

        /* Length bounds — rejects POC-20 self-reported-size abuse. */
        if (e->exp_min_len && cmd->payload_len < e->exp_min_len) return SCNG_DENY_PARAM;
        if (e->exp_max_len && cmd->payload_len > e->exp_max_len) return SCNG_DENY_PARAM;

        /* Parameter ranges. */
        if (e->n_params && cmd->payload == NULL) return SCNG_DENY_PARAM;
        for (uint8_t k = 0; k < e->n_params && k < SCNG_MAX_PARAM_SPECS; k++) {
            int64_t v = read_param(cmd->payload, &e->params[k], cmd->payload_len);
            if (v < e->params[k].min || v > e->params[k].max) return SCNG_DENY_PARAM;
        }

        /* Allowed system state (e.g. app load only in MAINTENANCE). */
        if (e->allowed_state && (state & e->allowed_state) == 0) return SCNG_DENY_STATE;

        /* Allowed source/path (e.g. must be a scheduled contact uplink). */
        if (e->allowed_source && (cmd->source & e->allowed_source) == 0) return SCNG_DENY_SOURCE;

        /* Rate ceiling (sliding 1 s window). */
        if (e->max_per_sec) {
            uint32_t sec = cmd->rx_time.Seconds;
            if (g_rate_sec[i] != sec) { g_rate_sec[i] = sec; g_rate_cnt[i] = 0; }
            if (++g_rate_cnt[i] > e->max_per_sec) return SCNG_DENY_RATE;
        }

        return SCNG_ALLOW;  /* matched and fully within envelope */
    }

    /* No legitimate entry matched -> default deny. This is the line that makes
       unknown / never-before-seen commands detectable. */
    return SCNG_DENY_UNKNOWN;
}

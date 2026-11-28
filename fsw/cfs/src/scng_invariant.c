// SpaceCOP-NG — L3: Stateful Invariant & Sequence Engine (implementation)
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "scng_invariant.h"
#include "scng_selfprotect.h"   /* SCNG_Alert */
#include <string.h>

static const SCNG_InvariantTable_t *g_tbl = NULL;

/* Boot assumption: nominal ops, checksumming on, no contact, no maintenance. */
static SCNG_StateMask_t g_state = SCNG_STATE_NOMINAL | SCNG_STATE_CS_ENABLED;

/* Per-rule runtime state (parallel to g_tbl->rules[]). */
static uint8_t  g_seq_progress[SCNG_MAX_INVARIANTS];
static uint32_t g_seq_first_s[SCNG_MAX_INVARIANTS];
static int64_t  g_drift_accum[SCNG_MAX_INVARIANTS];
static uint32_t g_drift_win_s[SCNG_MAX_INVARIANTS];

void SCNG_Invariant_Init(const SCNG_InvariantTable_t *tbl)
{
    g_tbl = tbl;
    memset(g_seq_progress, 0, sizeof g_seq_progress);
    memset(g_seq_first_s, 0, sizeof g_seq_first_s);
    memset(g_drift_accum, 0, sizeof g_drift_accum);
    memset(g_drift_win_s, 0, sizeof g_drift_win_s);
}

SCNG_StateMask_t SCNG_Invariant_GetState(void) { return g_state; }

void SCNG_Invariant_SetState(SCNG_StateMask_t set_bits, SCNG_StateMask_t clear_bits)
{
    g_state |=  set_bits;
    g_state &= ~clear_bits;
}

static bool step_match(const SCNG_SeqStep_t *s, const SCNG_Command_t *c)
{
    if (s->mid != c->mid_val) return false;
    if (s->any) return true;
    return (s->cc == c->cmd_code);
}

/* Track system-state changes implied by observed commands (not ground-driven).
   Only checksum enable/disable is inferred from commands; contact/maintenance
   come from the ground via SetState. */
static void update_tracked_state(const SCNG_Command_t *c)
{
    if (c->mid_val == SCNG_MID_CS_CMD) {
        if (c->cmd_code == SCNG_CC_CS_DISABLE_ALL)
            g_state &= ~SCNG_STATE_CS_ENABLED;
        else if (c->cmd_code == SCNG_CC_CS_ENABLE_ALL)
            g_state |=  SCNG_STATE_CS_ENABLED;
    }
}

/* Read the 'seconds' field (offset 0, u32) of a TIME adjust payload. */
static int64_t time_adjust_seconds(const SCNG_Command_t *c)
{
    uint32_t sec = 0;
    if (c->payload && c->payload_len >= 4) memcpy(&sec, c->payload, 4);
    return (int64_t)sec;
}

void SCNG_Invariant_OnCommand(const SCNG_Command_t *cmd)
{
    uint16_t i;
    uint32_t now = cmd->rx_time.Seconds;

    if (g_tbl == NULL) return;

    update_tracked_state(cmd);

    for (i = 0; i < g_tbl->count && i < SCNG_MAX_INVARIANTS; i++) {
        const SCNG_InvariantRule_t *r = &g_tbl->rules[i];
        if (!r->enabled) continue;

        switch (r->kind) {

        case SCNG_INV_FORBID_WHILE: {
            bool trig = (r->trig_mid == cmd->mid_val) &&
                        (r->trig_any || r->trig_cc == cmd->cmd_code);
            if (!trig) break;
            bool bits_set = (g_state & r->state_bits) == r->state_bits;
            /* state_set==1: fire when bits SET; ==0: fire when bits CLEAR */
            if ((r->state_set && bits_set) || (!r->state_set && !bits_set))
                SCNG_Alert(r->severity, r->iob_id, r->detail);
            break;
        }

        case SCNG_INV_REQUIRE_STATE: {
            bool trig = (r->trig_mid == cmd->mid_val) &&
                        (r->trig_any || r->trig_cc == cmd->cmd_code);
            if (!trig) break;
            if ((g_state & r->state_bits) != r->state_bits)
                SCNG_Alert(r->severity, r->iob_id, r->detail);
            break;
        }

        case SCNG_INV_TIME_DRIFT: {
            bool is_time = (cmd->mid_val == SCNG_MID_CFE_TIME_CMD) &&
                           (cmd->cmd_code == SCNG_CC_TIME_ADD_ADJUST ||
                            cmd->cmd_code == SCNG_CC_TIME_SUB_ADJUST ||
                            cmd->cmd_code == SCNG_CC_TIME_SET_TIME);
            if (!is_time) break;
            /* reset the window if it has elapsed */
            if (now - g_drift_win_s[i] > r->drift_window_s) {
                g_drift_win_s[i] = now;
                g_drift_accum[i] = 0;
            }
            g_drift_accum[i] += time_adjust_seconds(cmd);
            if (g_drift_accum[i] > (int64_t)r->drift_limit_s)
                SCNG_Alert(r->severity, r->iob_id, r->detail);
            break;
        }

        case SCNG_INV_SEQUENCE: {
            if (r->n_steps == 0) break;
            /* window expiry resets progress */
            if (g_seq_progress[i] > 0 && (now - g_seq_first_s[i]) > r->seq_window_s)
                g_seq_progress[i] = 0;

            if (step_match(&r->steps[g_seq_progress[i]], cmd)) {
                if (g_seq_progress[i] == 0) g_seq_first_s[i] = now;
                g_seq_progress[i]++;
                if (g_seq_progress[i] >= r->n_steps) {
                    SCNG_Alert(r->severity, r->iob_id, r->detail);
                    g_seq_progress[i] = 0;  /* re-arm */
                }
            }
            break;
        }

        default: break;
        }
    }
}

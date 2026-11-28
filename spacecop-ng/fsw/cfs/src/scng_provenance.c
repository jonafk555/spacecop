// SpaceCOP-NG — L4: Command Provenance & Anti-Replay (implementation)
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "scng_provenance.h"
#include "scng_invariant.h"    /* SCNG_Invariant_GetState — contact window */
#include "scng_selfprotect.h"  /* SCNG_Alert */
#include <string.h>
#include <stdio.h>

typedef struct {
    bool     used;
    uint16_t apid;
    uint16_t last_seq;
    uint32_t last_s;
    bool     have_last;
} ProvSlot_t;

static ProvSlot_t g_slots[SCNG_MAX_PROV_APIDS];

void SCNG_Prov_Init(void)
{
    memset(g_slots, 0, sizeof g_slots);
}

static ProvSlot_t *slot_for(uint16_t apid)
{
    uint16_t i, free_i = 0xFFFF;
    for (i = 0; i < SCNG_MAX_PROV_APIDS; i++) {
        if (g_slots[i].used && g_slots[i].apid == apid) return &g_slots[i];
        if (!g_slots[i].used && free_i == 0xFFFF) free_i = i;
    }
    if (free_i != 0xFFFF) {
        g_slots[free_i].used = true;
        g_slots[free_i].apid = apid;
        g_slots[free_i].have_last = false;
        return &g_slots[free_i];
    }
    return NULL;  /* table full — fall through without per-APID tracking */
}

/* CCSDS sequence count is 14-bit (0..16383) and wraps. */
#define SEQ_MOD 16384u
static bool is_wrap(uint16_t last, uint16_t cur)
{
    /* treat a small forward move across the 16383->0 boundary as a wrap */
    return (last > SEQ_MOD - 64) && (cur < 64);
}

void SCNG_Prov_OnCommand(SCNG_Command_t *cmd)
{
    SCNG_StateMask_t state = SCNG_Invariant_GetState();
    ProvSlot_t *s;

    /* --- source classification: in a scheduled contact we trust the primary
       uplink; outside one, the source is unknown (envelope then denies the
       privileged commands that require PRIMARY_UPLINK). --- */
    if (state & SCNG_STATE_CONTACT) {
        cmd->source = SCNG_SRC_PRIMARY_UPLINK;
    } else {
        cmd->source = SCNG_SRC_UNKNOWN;
        /* A command at all while no pass is scheduled is itself notable. */
        {
            char m[80];
            snprintf(m, sizeof m, "MID=0x%04X CC=%u arrived outside contact window",
                     cmd->mid_val, cmd->cmd_code);
            SCNG_Alert(SCNG_SEV_MED, "SCNG-NOCONTACT", m);
        }
    }

    /* --- per-APID sequence continuity --- */
    s = slot_for(cmd->apid);
    if (s == NULL) return;

    if (s->have_last) {
        uint16_t last = s->last_seq;
        uint16_t cur  = cmd->seq_count;

        if (cur == last) {
            char m[80];
            snprintf(m, sizeof m, "APID=0x%03X duplicate seq=%u (replay)", cmd->apid, cur);
            SCNG_Alert(SCNG_SEV_HIGH, "SCNG-REPLAY", m);   /* POC-18 */
        } else if (cur < last && !is_wrap(last, cur)) {
            char m[80];
            snprintf(m, sizeof m, "APID=0x%03X seq rollback %u->%u", cmd->apid, last, cur);
            SCNG_Alert(SCNG_SEV_HIGH, "SCNG-ROLLBACK", m); /* replay / spoof */
        } else {
            uint16_t gap = (uint16_t)((cur - last + SEQ_MOD) % SEQ_MOD);
            if (gap > 16) {
                char m[80];
                snprintf(m, sizeof m, "APID=0x%03X seq gap %u (loss/injection)", cmd->apid, gap);
                SCNG_Alert(SCNG_SEV_LOW, "SCNG-GAP", m);
            }
        }
    }

    s->last_seq  = cmd->seq_count;
    s->last_s    = cmd->rx_time.Seconds;
    s->have_last = true;
}

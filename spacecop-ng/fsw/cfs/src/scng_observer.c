// SpaceCOP-NG — L1: Total Bus Mediation (implementation)
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "scng_observer.h"
#include "scng_selfprotect.h"  /* SCNG_Alert                       */
#include "scng_provenance.h"   /* SCNG_Prov_OnCommand              */
#include "scng_envelope.h"     /* SCNG_Envelope_Check              */
#include "scng_invariant.h"    /* SCNG_Invariant_OnCommand         */
#include <string.h>
#include <stdio.h>

/*=======================================================================================
** Decode an SB buffer into the shared SCNG_Command_t.
** Returns false if the buffer is unusable.
**=======================================================================================*/
static bool scng_decode(CFE_SB_Buffer_t *buf, SCNG_Command_t *out)
{
    CFE_MSG_Message_t *msg;
    CFE_MSG_Size_t     size   = 0;
    CFE_MSG_Type_t     type   = CFE_MSG_Type_Invalid;
    CFE_MSG_FcnCode_t  fcn    = 0;
    CFE_MSG_ApId_t     apid   = 0;
    CFE_MSG_SequenceCount_t seq = 0;
    size_t             hdr_len;

    if (buf == NULL) return false;
    msg = &buf->Msg;

    memset(out, 0, sizeof(*out));
    CFE_MSG_GetMsgId(msg, &out->MsgId);
    out->mid_val = (uint16_t)CFE_SB_MsgIdToValue(out->MsgId);

    CFE_MSG_GetSize(msg, &size);
    CFE_MSG_GetType(msg, &type);
    CFE_MSG_GetApId(msg, &apid);
    CFE_MSG_GetSequenceCount(msg, &seq);

    out->is_cmd    = (type == CFE_MSG_Type_Cmd);
    out->apid      = (uint16_t)apid;
    out->seq_count = (uint16_t)seq;
    out->rx_time   = CFE_TIME_GetTime();
    out->source    = SCNG_SRC_UNKNOWN;  /* refined by L4 contact/source tracking */

    if (out->is_cmd) {
        CFE_MSG_GetFcnCode(msg, &fcn);
        out->cmd_code = (uint8_t)fcn;
        hdr_len = sizeof(CFE_MSG_CommandHeader_t);
    } else {
        hdr_len = sizeof(CFE_MSG_TelemetryHeader_t);
    }

    /* Payload = bytes after the secondary header. Guard against under/over-sized
       frames (POC-20 self-reported-size abuse): clamp, don't trust. */
    if ((size_t)size > hdr_len) {
        out->payload     = (const uint8_t *)msg + hdr_len;
        out->payload_len = (uint16_t)((size_t)size - hdr_len);
    } else {
        out->payload     = NULL;
        out->payload_len = 0;
    }
    return true;
}

/*=======================================================================================
** Dispatch — L4 provenance, then L2 envelope, then L3 invariant.
** Order matters: provenance tags source/replay first; the envelope's
** allowed_source check can then use it, and the invariant engine sees a fully
** classified command.
**=======================================================================================*/
void SCNG_Observer_Dispatch(CFE_SB_Buffer_t *buf)
{
    SCNG_Command_t cmd;

    if (!scng_decode(buf, &cmd)) return;

    /* L4 — provenance / anti-replay. Populates cmd.source, flags replays. */
    SCNG_Prov_OnCommand(&cmd);

    /* We only gate commands through the envelope/invariant engines. Telemetry
       is still seen (for provenance and future telemetry-range checks) but is
       not subject to the command allowlist. */
    if (cmd.is_cmd) {
        /* L2 — positive security model (default-deny). */
        SCNG_Verdict_t v = SCNG_Envelope_Check(&cmd);
        if (v != SCNG_ALLOW) {
            char m[96];
            snprintf(m, sizeof m, "MID=0x%04X CC=%u verdict=%d len=%u",
                     cmd.mid_val, cmd.cmd_code, (int)v, cmd.payload_len);
            SCNG_Alert(SCNG_SEV_HIGH, "SCNG-ENV", m);
        }

        /* L3 — stateful invariants & sequences (runs regardless of L2 verdict,
           because it also tracks state transitions used by later rules). */
        SCNG_Invariant_OnCommand(&cmd);
    }
}

/*=======================================================================================
** Service one message (blocking) — baseline RunCmdTable equivalent.
**=======================================================================================*/
void SCNG_Observer_ServiceOnce(CFE_SB_PipeId_t pipe)
{
    CFE_SB_Buffer_t *buf = NULL;
    int32 status = CFE_SB_ReceiveBuffer(&buf, pipe, CFE_SB_PEND_FOREVER);
    if (status == CFE_SUCCESS && buf != NULL) {
        SCNG_Observer_Dispatch(buf);
    }
}

/*=======================================================================================
** Subscription management
**=======================================================================================*/
int32 SCNG_Observer_Init(const uint16_t *monitored_mids, uint16_t n_mids,
                         CFE_SB_PipeId_t pipe)
{
    uint16_t i;
    int32    status;

    for (i = 0; i < n_mids; i++) {
        status = CFE_SB_Subscribe(CFE_SB_ValueToMsgId(monitored_mids[i]), pipe);
        if (status != CFE_SUCCESS) {
            CFE_EVS_SendEvent(9200, CFE_EVS_EventType_ERROR,
                              "SCNG L1: subscribe MID 0x%04X failed (%ld)",
                              (unsigned)monitored_mids[i], (long)status);
        }
    }
    CFE_EVS_SendEvent(9201, CFE_EVS_EventType_INFORMATION,
                      "SCNG L1: observing %u command MIDs", (unsigned)n_mids);
    return CFE_SUCCESS;
}

/* cFE-CE does not expose a clean "am I still subscribed?" query, so the audit is
   realized defensively: re-subscribe each intended MID (idempotent when the
   route exists) and count the ones that error. At 1 Hz this both *detects* a
   POC-31 teardown (non-success / newly-created route) and *heals* it within one
   cycle. A production build should instead query the SB routing table or hook
   the core transmit path. */
uint16_t SCNG_Observer_VerifySubscriptions(CFE_SB_PipeId_t pipe,
                                           const uint16_t *mids, uint16_t n)
{
    uint16_t i, problems = 0;
    for (i = 0; i < n; i++) {
        int32 status = CFE_SB_Subscribe(CFE_SB_ValueToMsgId(mids[i]), pipe);
        if (status != CFE_SUCCESS) {
            problems++;
        }
    }
    return problems;
}

void SCNG_Observer_Resubscribe(CFE_SB_PipeId_t pipe,
                               const uint16_t *mids, uint16_t n)
{
    uint16_t i;
    for (i = 0; i < n; i++) {
        (void)CFE_SB_Subscribe(CFE_SB_ValueToMsgId(mids[i]), pipe);
    }
}

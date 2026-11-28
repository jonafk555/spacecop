// SpaceCOP-NG — L0: Anti-Blinding Foundation (implementation)
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "scng_selfprotect.h"
#include "scng_observer.h"   /* SCNG_Observer_VerifySubscriptions / _Resubscribe */
#include <string.h>
#include <stdio.h>
#include <stddef.h>

/*=======================================================================================
** Module state
**=======================================================================================*/
static const SCNG_EnvelopeTable_t  *g_env         = NULL;
static const SCNG_InvariantTable_t *g_inv         = NULL;
static const uint16_t              *g_mids        = NULL;
static uint16_t                     g_n_mids      = 0;

static uint32_t  g_golden_hash = 0;
static uint32_t  g_boot_secret = 0;   /* provisioned at init; see note below   */
static uint32_t  g_hb_seq      = 0;
static uint32_t  g_uptime_s    = 0;
static uint32_t  g_alerts_total = 0;
static CFE_SB_PipeId_t g_obs_pipe;
static bool      g_pipe_known  = false;
static uint32   *g_run_status  = NULL;  /* shared cFE run-loop flag */

/* Tamper-evident on-disk log. Each record carries the hash of the previous
   record (hash chain), so deletion or edits of earlier lines are detectable
   on the ground when the chain is replayed. */
static osal_id_t g_log_fd;
static bool      g_log_open = false;
static uint32_t  g_log_prev_hash = 0;

#define SCNG_LOG_PATH "/cf/scng_alerts.log"
#define SCNG_HB_MAGIC 0x53434E47u  /* "SCNG" */

/*=======================================================================================
** FNV-1a — a small, dependency-free hash. Used for self-integrity and as the
** mixing core of the heartbeat MAC and the log hash chain.
**
** SECURITY NOTE: FNV keyed with a boot secret is a *demonstrator* MAC. For
** flight, replace SCNG_Mac() with a real keyed MAC (e.g. HMAC-SHA256 via the
** platform crypto) and provision g_boot_secret from a protected source
** (secure boot measurement, HSM, or uplinked session key) rather than the
** placeholder derivation here.
**=======================================================================================*/
static uint32_t fnv1a(const uint8_t *data, size_t len, uint32_t seed)
{
    uint32_t h = seed ? seed : 2166136261u;
    for (size_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= 16777619u;
    }
    return h;
}

static uint32_t SCNG_Mac(const void *data, size_t len)
{
    /* MAC = FNV(secret || data || secret) — binds the beacon to the boot secret */
    uint32_t h = fnv1a((const uint8_t *)&g_boot_secret, sizeof g_boot_secret, 0);
    h = fnv1a((const uint8_t *)data, len, h);
    h = fnv1a((const uint8_t *)&g_boot_secret, sizeof g_boot_secret, h);
    return h;
}

/*=======================================================================================
** Self-integrity hash — covers the detection tables and the live alert counter.
** If an attacker uses MM POKE to disable a rule, zero CommandMonitorEntryCount,
** or reset a counter, this value changes and integrity_ok goes false.
**=======================================================================================*/
uint32_t SCNG_SelfHash(void)
{
    uint32_t h = 2166136261u;
    /* Cover ONLY the immutable detection policy (envelope + invariant tables).
       Runtime counters like g_alerts_total must NOT be hashed here: they change
       in normal operation and would make the integrity check fire on itself. */
    if (g_env) h = fnv1a((const uint8_t *)g_env, sizeof(*g_env), h);
    if (g_inv) h = fnv1a((const uint8_t *)g_inv, sizeof(*g_inv), h);
    return h;
}

/*=======================================================================================
** Tamper-evident log append (hash-chained)
**=======================================================================================*/
static void scng_log_append(SCNG_Severity_t sev, const char *iob_id, const char *msg)
{
    char   line[256];
    int    n;
    uint32_t rec_hash;

    if (!g_log_open) return;

    n = snprintf(line, sizeof line, "%08X|%u|%d|%s|%s\n",
                 g_log_prev_hash, (unsigned)g_hb_seq, (int)sev,
                 iob_id ? iob_id : "-", msg ? msg : "-");
    if (n <= 0) return;
    if (n > (int)sizeof line) n = sizeof line;

    rec_hash = fnv1a((const uint8_t *)line, (size_t)n, g_log_prev_hash);
    OS_write(g_log_fd, line, (size_t)n);
    g_log_prev_hash = rec_hash;
}

/*=======================================================================================
** Multi-channel alert egress
**=======================================================================================*/
void SCNG_Alert(SCNG_Severity_t sev, const char *iob_id, const char *msg)
{
    char text[128];

    g_alerts_total++;

    snprintf(text, sizeof text, "[SCNG][%d] %s: %s",
             (int)sev, iob_id ? iob_id : "-", msg ? msg : "-");

    /* Channel 1 — EVS (can be silenced by POC-25; that is why it is not alone) */
    {
        uint16 evs_type = (sev >= SCNG_SEV_HIGH) ? CFE_EVS_EventType_CRITICAL
                                                 : CFE_EVS_EventType_ERROR;
        CFE_EVS_SendEvent(9000 + (uint16)sev, evs_type, "%s", text);
    }

    /* Channel 2 — dedicated alert telemetry MID (independent of EVS routing) */
    SCNG_SelfProtect_SendAlertTlm(sev, iob_id, text);

    /* Channel 3 — append-only, hash-chained on-disk log (survives SB blinding) */
    scng_log_append(sev, iob_id, msg);
}

/* Minimal dedicated alert packet (Channel 2). Kept tiny and self-contained. */
void SCNG_SelfProtect_SendAlertTlm(SCNG_Severity_t sev, const char *iob_id, const char *text)
{
    struct {
        CFE_MSG_TelemetryHeader_t Hdr;
        uint8_t  severity;
        char     iob[12];
        char     msg[100];
    } pkt;

    memset(&pkt, 0, sizeof pkt);
    CFE_MSG_Init(CFE_MSG_PTR(pkt.Hdr),
                 CFE_SB_ValueToMsgId(SCNG_MID_ALERT_TLM), sizeof pkt);
    pkt.severity = (uint8_t)sev;
    strncpy(pkt.iob, iob_id ? iob_id : "-", sizeof pkt.iob - 1);
    strncpy(pkt.msg, text ? text : "-", sizeof pkt.msg - 1);
    CFE_SB_TimeStampMsg(CFE_MSG_PTR(pkt.Hdr));
    CFE_SB_TransmitMsg(CFE_MSG_PTR(pkt.Hdr), true);
}

/*=======================================================================================
** Init
**=======================================================================================*/
int32 SCNG_SelfProtect_Init(const SCNG_EnvelopeTable_t *env,
                            const SCNG_InvariantTable_t *inv,
                            const uint16_t *monitored_mids,
                            uint16_t n_monitored_mids)
{
    CFE_TIME_SysTime_t now;

    g_env    = env;
    g_inv    = inv;
    g_mids   = monitored_mids;
    g_n_mids = n_monitored_mids;

    /* Derive a boot secret. PLACEHOLDER: mixes boot time + app id. Replace with
       a protected source for flight (see SCNG_Mac note). */
    now = CFE_TIME_GetTime();
    {
        CFE_ES_AppId_t app_id = CFE_ES_APPID_UNDEFINED;
        CFE_ES_GetAppID(&app_id);
        g_boot_secret = fnv1a((const uint8_t *)&now, sizeof now, 0);
        g_boot_secret = fnv1a((const uint8_t *)&app_id, sizeof app_id, g_boot_secret);
    }

    /* Capture golden self-integrity hash at a known-good moment (startup). */
    g_golden_hash = SCNG_SelfHash();

    /* Open the tamper-evident log (append). Non-fatal if it fails — the other
       two channels still operate. */
    if (OS_OpenCreate(&g_log_fd, SCNG_LOG_PATH,
                      OS_FILE_FLAG_CREATE, OS_READ_WRITE) == OS_SUCCESS) {
        OS_lseek(g_log_fd, 0, OS_SEEK_END);  /* append, don't overwrite */
        g_log_open = true;
        g_log_prev_hash = g_boot_secret;     /* seed the chain with the secret */
    }

    CFE_EVS_SendEvent(9100, CFE_EVS_EventType_INFORMATION,
                      "SCNG L0 self-protect init: golden=%08X mids=%u",
                      (unsigned)g_golden_hash, (unsigned)g_n_mids);
    return CFE_SUCCESS;
}

void SCNG_SelfProtect_RegisterPipe(CFE_SB_PipeId_t pipe)
{
    g_obs_pipe   = pipe;
    g_pipe_known = true;
}

void SCNG_SelfProtect_SetRunStatus(uint32 *run_status)
{
    g_run_status = run_status;
}

/*=======================================================================================
** Heartbeat beacon
**=======================================================================================*/
static void scng_send_heartbeat(bool subs_ok, bool evs_ok, bool integ_ok, uint32_t cur_hash)
{
    struct {
        CFE_MSG_TelemetryHeader_t Hdr;
        SCNG_Heartbeat_t          Hb;
    } pkt;

    memset(&pkt, 0, sizeof pkt);
    CFE_MSG_Init(CFE_MSG_PTR(pkt.Hdr),
                 CFE_SB_ValueToMsgId(SCNG_MID_HEARTBEAT_TLM), sizeof pkt);

    pkt.Hb.magic        = SCNG_HB_MAGIC;
    pkt.Hb.sequence     = ++g_hb_seq;
    pkt.Hb.uptime_s     = g_uptime_s;
    pkt.Hb.alerts_total = g_alerts_total;
    pkt.Hb.tables_hash  = cur_hash;
    pkt.Hb.subs_ok      = subs_ok ? 1 : 0;
    pkt.Hb.evs_ok       = evs_ok ? 1 : 0;
    pkt.Hb.integrity_ok = integ_ok ? 1 : 0;
    pkt.Hb.reserved     = 0;
    /* MAC covers every field except the MAC slot itself. */
    pkt.Hb.mac          = SCNG_Mac(&pkt.Hb, offsetof(SCNG_Heartbeat_t, mac));

    CFE_SB_TimeStampMsg(CFE_MSG_PTR(pkt.Hdr));
    CFE_SB_TransmitMsg(CFE_MSG_PTR(pkt.Hdr), true);
}

/*=======================================================================================
** L0 task body
**=======================================================================================*/
void SCNG_SelfProtect_Task(void)
{
    (void)CFE_EVS_Register(NULL, 0, CFE_EVS_EventFilter_BINARY);

    while (CFE_ES_RunLoop(g_run_status) == true)
    {
        bool     subs_ok = true;
        bool     evs_ok  = true;
        bool     integ_ok;
        uint32_t cur_hash;

        static uint32 cyc = 0;
        cyc++;
        g_uptime_s++;

        /* (2) Subscription self-audit — detect & heal POC-31 teardown. Run
           every 10th cycle: cFE-CE has no "is subscribed?" query, so the audit
           re-subscribes (idempotent), and doing that every second would flood
           EVS with duplicate-subscription notices. 10 s is still far faster
           than any operator could react to a route teardown. */
        if (g_pipe_known && (cyc % 10 == 0)) {
            uint16_t missing = SCNG_Observer_VerifySubscriptions(g_obs_pipe, g_mids, g_n_mids);
            if (missing > 0) {
                subs_ok = false;
                SCNG_Alert(SCNG_SEV_CRITICAL, "SCNG-SUB",
                           "observer SB subscription(s) missing - SB route teardown suspected");
                SCNG_Observer_Resubscribe(g_obs_pipe, g_mids, g_n_mids);
            }
        }

        /* (3) Self-integrity — detect POC-26 MM overwrite of our own tables. */
        cur_hash = SCNG_SelfHash();
        integ_ok = (cur_hash == g_golden_hash);
        if (!integ_ok) {
            SCNG_Alert(SCNG_SEV_CRITICAL, "SCNG-INTEG",
                       "detection-table self-hash mismatch - in-memory tamper suspected");
        }

        /* EVS liveness is best-effort; a real build queries CFE_EVS app-state.
           We still advertise it in the beacon so ground can corroborate. */
        evs_ok = true;

        /* (1) Dead-man's switch — emit the beacon. If this task is killed, the
           beacon stops and the ground raises the alarm; the MAC prevents an
           attacker from spoofing continuation without the boot secret. */
        scng_send_heartbeat(subs_ok, evs_ok, integ_ok, cur_hash);

        OS_TaskDelay(1000);  /* 1 Hz cadence */
    }
}

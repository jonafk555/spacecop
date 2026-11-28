// SpaceCOP-NG (Next Generation) — improved detection core
// SPDX-License-Identifier: LGPL-3.0-or-later
//
// scng_common.h — shared configuration, MIDs, and type definitions for all
// SpaceCOP-NG layers (L0 self-protect, L1 observer, L2 envelope, L3 invariant,
// L4 provenance).
//
// Design thesis (see README.md): the baseline SpaceCOP-CE uses a *blocklist*
// command monitor — it only ever sees the (MID,CC) pairs hardcoded in its
// table, and it can be blinded by silencing EVS / tearing down its SB
// subscription / overwriting its own tables in memory. SpaceCOP-NG replaces
// that with a positive security model (default-deny command envelope),
// complete bus observation, a stateful invariant engine, command provenance,
// and a self-protecting dead-man's-switch core.

#ifndef SCNG_COMMON_H
#define SCNG_COMMON_H

#include "cfe.h"
#include <stdint.h>
#include <stdbool.h>

/*=======================================================================================
** Table capacities
**=======================================================================================*/
#define SCNG_MAX_MONITORED_MIDS   32   /* L1: how many command MIDs we observe        */
#define SCNG_MAX_ENVELOPE         64   /* L2: legitimate command-envelope entries      */
#define SCNG_MAX_PARAM_SPECS       6   /* L2: parameter constraints per envelope entry */
#define SCNG_MAX_INVARIANTS       32   /* L3: system invariant / sequence rules        */
#define SCNG_MAX_SEQ_STEPS         6   /* L3: steps in a sequence invariant            */
#define SCNG_MAX_PROV_APIDS       64   /* L4: per-APID provenance tracking slots        */

/*=======================================================================================
** Message IDs
**
** NOTE: cFE *core* command MIDs are stable across missions (CCSDS v1 defaults).
** App MIDs (TO/CI/SCH/MM/CS/CF) are mission-specific — the values below are the
** common NOS3/cFS defaults used by the red-team PoC set this build was validated
** against. An integrator MUST confirm these against their own mission's
** topicid / msgid headers. They live here (not in external headers) so the NG
** core stays self-contained and builds even where an app header is absent.
**=======================================================================================*/
/* cFE core command MIDs */
#define SCNG_MID_CFE_EVS_CMD   0x1801u
#define SCNG_MID_CFE_SB_CMD    0x1803u
#define SCNG_MID_CFE_TBL_CMD   0x1804u
#define SCNG_MID_CFE_TIME_CMD  0x1805u
#define SCNG_MID_CFE_ES_CMD    0x1806u
/* App command MIDs (mission-specific — verify per mission) */
#define SCNG_MID_TO_LAB_CMD    0x1880u
#define SCNG_MID_CI_LAB_CMD    0x1884u
#define SCNG_MID_SCH_LAB_CMD   0x1882u
#define SCNG_MID_MM_CMD        0x1888u
#define SCNG_MID_CS_CMD        0x189Cu
#define SCNG_MID_CF_CMD        0x18B3u

/* SpaceCOP-NG self telemetry (distinct from baseline so both can coexist) */
#define SCNG_MID_HEARTBEAT_TLM 0x08F0u  /* L0 dead-man's-switch liveness beacon   */
#define SCNG_MID_ALERT_TLM     0x08F1u  /* L0 dedicated alert channel (not EVS)   */

/*=======================================================================================
** Common command codes referenced by the envelope / invariant tables
**=======================================================================================*/
/* cFE TIME — note the baseline only watched SET_TIME_CC; NG covers them all */
#define SCNG_CC_TIME_SET_STATE   3
#define SCNG_CC_TIME_ADD_LAT     4
#define SCNG_CC_TIME_SUB_LAT     5
#define SCNG_CC_TIME_SET_TIME    6
#define SCNG_CC_TIME_SET_MET     7
#define SCNG_CC_TIME_SET_STCF    8
#define SCNG_CC_TIME_ADD_ADJUST  9
#define SCNG_CC_TIME_SUB_ADJUST 10
/* cFE ES app lifecycle */
#define SCNG_CC_ES_RESTART       2
#define SCNG_CC_ES_START_APP     4
#define SCNG_CC_ES_STOP_APP      5
#define SCNG_CC_ES_RESTART_APP   6
#define SCNG_CC_ES_RELOAD_APP    7
/* CS (checksum) — disable/enable used by the POC-29 evasion chain */
#define SCNG_CC_CS_DISABLE_ALL   2
#define SCNG_CC_CS_ENABLE_ALL    3
/* MM (memory manager) — arbitrary R/W primitives */
#define SCNG_CC_MM_POKE          3
#define SCNG_CC_MM_LOAD_MEM      2
/* SB route control used by POC-31 */
#define SCNG_CC_SB_DISABLE_ROUTE 8
/* EVS disable used by POC-25 */
#define SCNG_CC_EVS_DISABLE_APP_EVENTTYPE 6

/*=======================================================================================
** Shared verdict / severity enums
**=======================================================================================*/
typedef enum {
    SCNG_ALLOW = 0,     /* command is inside the legitimate envelope           */
    SCNG_DENY_UNKNOWN,  /* no envelope entry matched (default-deny)            */
    SCNG_DENY_PARAM,    /* a parameter was out of its allowed range           */
    SCNG_DENY_RATE,     /* command rate exceeded the allowed ceiling          */
    SCNG_DENY_STATE,    /* command not permitted in current system state      */
    SCNG_DENY_SOURCE    /* command arrived from an unexpected source/path     */
} SCNG_Verdict_t;

typedef enum {
    SCNG_SEV_INFO = 0,
    SCNG_SEV_LOW,
    SCNG_SEV_MED,
    SCNG_SEV_HIGH,
    SCNG_SEV_CRITICAL   /* reserved for anti-IDS / self-tamper / blinding events */
} SCNG_Severity_t;

/*=======================================================================================
** System state bitmask — maintained by L3, consulted by L2 (allowed_state_mask)
** and L3 invariants. One bit per operationally-meaningful condition.
**=======================================================================================*/
typedef uint32_t SCNG_StateMask_t;
#define SCNG_STATE_NOMINAL        (1u << 0)
#define SCNG_STATE_MAINTENANCE    (1u << 1)  /* authorized maintenance window open    */
#define SCNG_STATE_CONTACT        (1u << 2)  /* within a scheduled ground-contact pass*/
#define SCNG_STATE_CS_ENABLED     (1u << 3)  /* onboard checksumming currently active */
#define SCNG_STATE_SAFE_MODE      (1u << 4)

/* Source/path bitmask — maintained by L4, consulted by L2 (allowed_source_mask) */
typedef uint32_t SCNG_SourceMask_t;
#define SCNG_SRC_PRIMARY_UPLINK   (1u << 0)
#define SCNG_SRC_SECONDARY_UPLINK (1u << 1)
#define SCNG_SRC_ONBOARD_STORED   (1u << 2)  /* ATS/RTS stored-command sequence        */
#define SCNG_SRC_UNKNOWN          (1u << 31)

/*=======================================================================================
** L2 — Command envelope (positive security model) types
**=======================================================================================*/
typedef enum {
    SCNG_PT_U8 = 0, SCNG_PT_U16, SCNG_PT_U32, SCNG_PT_I32
} SCNG_ParamType_t;

/* One parameter constraint inside a command's payload (after the secondary header) */
typedef struct {
    uint16_t          offset;   /* byte offset into the command payload              */
    SCNG_ParamType_t  type;     /* how to decode the field                           */
    int64_t           min;      /* inclusive lower bound                             */
    int64_t           max;      /* inclusive upper bound                            */
} SCNG_ParamSpec_t;

/* One legitimate command definition. Anything that does not match an entry like
   this (with all its constraints satisfied) is denied by default. */
typedef struct {
    uint8_t           in_use;
    uint16_t          mid;              /* command MID                                */
    uint8_t           cmd_any;          /* 1 = match any CC for this MID              */
    uint8_t           cmd_code;         /* specific CC when cmd_any == 0              */
    uint16_t          exp_min_len;      /* minimum valid payload length (anti-POC-20) */
    uint16_t          exp_max_len;      /* maximum valid payload length               */
    uint8_t           n_params;
    SCNG_ParamSpec_t  params[SCNG_MAX_PARAM_SPECS];
    uint16_t          max_per_sec;      /* 0 = unlimited; else rate ceiling           */
    SCNG_StateMask_t  allowed_state;    /* 0 = any; else required state bits           */
    SCNG_SourceMask_t allowed_source;   /* 0 = any; else permitted source bits         */
    char              label[24];        /* human-readable, e.g. "TIME.SET_TIME"        */
} SCNG_EnvelopeEntry_t;

typedef struct {
    uint16_t             count;
    SCNG_EnvelopeEntry_t entries[SCNG_MAX_ENVELOPE];
} SCNG_EnvelopeTable_t;

/*=======================================================================================
** L3 — Invariant / sequence engine types
**=======================================================================================*/
typedef enum {
    SCNG_INV_FORBID_WHILE = 0, /* (mid,cc) must NOT occur while state bit set/clear   */
    SCNG_INV_REQUIRE_STATE,    /* (mid,cc) requires a state bit to be set             */
    SCNG_INV_TIME_DRIFT,       /* cumulative time adjustment over window > threshold  */
    SCNG_INV_SEQUENCE          /* ordered (mid,cc) steps seen within window = attack  */
} SCNG_InvKind_t;

typedef struct { uint16_t mid; uint8_t cc; uint8_t any; } SCNG_SeqStep_t;

typedef struct {
    uint8_t         enabled;
    SCNG_InvKind_t  kind;
    char            iob_id[12];
    SCNG_Severity_t severity;

    /* FORBID_WHILE / REQUIRE_STATE */
    uint16_t          trig_mid;
    uint8_t           trig_cc;
    uint8_t           trig_any;
    SCNG_StateMask_t  state_bits;   /* bits of interest                               */
    uint8_t           state_set;    /* 1: fires when bits SET; 0: when bits CLEAR     */

    /* TIME_DRIFT */
    uint32_t          drift_window_s;
    uint32_t          drift_limit_s;

    /* SEQUENCE */
    uint8_t           n_steps;
    SCNG_SeqStep_t    steps[SCNG_MAX_SEQ_STEPS];
    uint32_t          seq_window_s;

    char              detail[64];
} SCNG_InvariantRule_t;

typedef struct {
    uint16_t             count;
    SCNG_InvariantRule_t rules[SCNG_MAX_INVARIANTS];
} SCNG_InvariantTable_t;

/*=======================================================================================
** Decoded command passed between layers (built once by L1, reused by L2/L3/L4)
**=======================================================================================*/
typedef struct {
    CFE_SB_MsgId_t      MsgId;
    uint16_t            mid_val;    /* CFE_SB_MsgIdToValue(MsgId)                      */
    uint8_t             cmd_code;   /* function code                                  */
    bool                is_cmd;     /* true = command, false = telemetry              */
    uint16_t            apid;       /* CCSDS APID (for provenance)                     */
    uint16_t            seq_count;  /* CCSDS sequence count (for anti-replay)          */
    const uint8_t      *payload;    /* pointer to bytes after the secondary header     */
    uint16_t            payload_len;
    CFE_TIME_SysTime_t  rx_time;
    SCNG_SourceMask_t   source;
} SCNG_Command_t;

#endif /* SCNG_COMMON_H */

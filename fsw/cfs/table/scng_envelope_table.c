// SpaceCOP-NG — L2 legitimate-command envelope (policy as data)
// SPDX-License-Identifier: LGPL-3.0-or-later
//
// This table IS the security policy. It enumerates the small set of commands
// that are legitimate in this mission, with the conditions under which each is
// legitimate. Everything NOT described here is denied by default — that single
// property is what makes unknown/novel attacks detectable without enumerating
// them.
//
// Policy stance taken here (red-team-hardening posture):
//   * EVS-disable and SB-route-disable are intentionally ABSENT -> always denied.
//     These should never arrive from the uplink in this mission, and denying
//     them closes the two blinding attacks (POC-25 EVS silence, POC-31 SB cut).
//   * cFE TIME: only SET_TIME is a nominal operation, and only inside a contact
//     window, usec bounded. Every other TIME CC (SET_MET/STCF/ADD_ADJUST/...) is
//     absent -> denied. This closes the POC-38 bypass that used the un-watched
//     TIME CCs.
//   * ES app lifecycle, TBL load/activate, MM write, CS enable/disable are
//     legitimate ONLY in an authorized MAINTENANCE window -> nominal-ops
//     injection of them (POC-28/21/26/29) is denied by state.

#include "scng_common.h"
#include "scng_tables.h"

const SCNG_EnvelopeTable_t SCNG_EnvelopeTable = {
    .count = 10,
    .entries = {
        /* 0: CI_LAB NOOP — connectivity check, high rate tolerated */
        { .in_use=1, .mid=SCNG_MID_CI_LAB_CMD, .cmd_any=0, .cmd_code=0,
          .exp_min_len=0, .exp_max_len=8, .n_params=0,
          .max_per_sec=20, .allowed_state=0, .allowed_source=0,
          .label="CI_LAB.NOOP" },

        /* 1: Housekeeping request from the scheduler — frequent, benign */
        { .in_use=1, .mid=SCNG_MID_SCH_LAB_CMD, .cmd_any=1, .cmd_code=0,
          .exp_min_len=0, .exp_max_len=16, .n_params=0,
          .max_per_sec=50, .allowed_state=0, .allowed_source=0,
          .label="SCH.HK" },

        /* 2: TIME SET_TIME — nominal time sync. Payload = sec(u32)+usec(u32).
              usec bounded to a valid range; contact-window only; <=1/s. */
        { .in_use=1, .mid=SCNG_MID_CFE_TIME_CMD, .cmd_any=0, .cmd_code=SCNG_CC_TIME_SET_TIME,
          .exp_min_len=8, .exp_max_len=8, .n_params=1,
          .params={ { .offset=4, .type=SCNG_PT_U32, .min=0, .max=999999 } },
          .max_per_sec=1, .allowed_state=SCNG_STATE_CONTACT, .allowed_source=SCNG_SRC_PRIMARY_UPLINK,
          .label="TIME.SET_TIME" },

        /* 3: TO_LAB enable output — telemetry routing; contact only, rate 2/s */
        { .in_use=1, .mid=SCNG_MID_TO_LAB_CMD, .cmd_any=0, .cmd_code=6,
          .exp_min_len=0, .exp_max_len=32, .n_params=0,
          .max_per_sec=2, .allowed_state=SCNG_STATE_CONTACT, .allowed_source=SCNG_SRC_PRIMARY_UPLINK,
          .label="TO_LAB.ENABLE_OUT" },

        /* 4-7: ES app lifecycle — legitimate ONLY in a maintenance window. */
        { .in_use=1, .mid=SCNG_MID_CFE_ES_CMD, .cmd_any=0, .cmd_code=SCNG_CC_ES_START_APP,
          .exp_min_len=0, .exp_max_len=64, .n_params=0,
          .max_per_sec=1, .allowed_state=SCNG_STATE_MAINTENANCE, .allowed_source=SCNG_SRC_PRIMARY_UPLINK,
          .label="ES.START_APP" },
        { .in_use=1, .mid=SCNG_MID_CFE_ES_CMD, .cmd_any=0, .cmd_code=SCNG_CC_ES_STOP_APP,
          .exp_min_len=0, .exp_max_len=64, .n_params=0,
          .max_per_sec=1, .allowed_state=SCNG_STATE_MAINTENANCE, .allowed_source=SCNG_SRC_PRIMARY_UPLINK,
          .label="ES.STOP_APP" },
        { .in_use=1, .mid=SCNG_MID_CFE_ES_CMD, .cmd_any=0, .cmd_code=SCNG_CC_ES_RESTART_APP,
          .exp_min_len=0, .exp_max_len=64, .n_params=0,
          .max_per_sec=1, .allowed_state=SCNG_STATE_MAINTENANCE, .allowed_source=SCNG_SRC_PRIMARY_UPLINK,
          .label="ES.RESTART_APP" },
        { .in_use=1, .mid=SCNG_MID_CFE_ES_CMD, .cmd_any=0, .cmd_code=SCNG_CC_ES_RELOAD_APP,
          .exp_min_len=0, .exp_max_len=64, .n_params=0,
          .max_per_sec=1, .allowed_state=SCNG_STATE_MAINTENANCE, .allowed_source=SCNG_SRC_PRIMARY_UPLINK,
          .label="ES.RELOAD_APP" },

        /* 8: TBL load — maintenance only (closes POC-21 nominal-ops table swap) */
        { .in_use=1, .mid=SCNG_MID_CFE_TBL_CMD, .cmd_any=1, .cmd_code=0,
          .exp_min_len=0, .exp_max_len=128, .n_params=0,
          .max_per_sec=2, .allowed_state=SCNG_STATE_MAINTENANCE, .allowed_source=SCNG_SRC_PRIMARY_UPLINK,
          .label="TBL.*" },

        /* 9: MM memory ops — maintenance only (closes POC-26 nominal-ops R/W) */
        { .in_use=1, .mid=SCNG_MID_MM_CMD, .cmd_any=1, .cmd_code=0,
          .exp_min_len=0, .exp_max_len=256, .n_params=0,
          .max_per_sec=4, .allowed_state=SCNG_STATE_MAINTENANCE, .allowed_source=SCNG_SRC_PRIMARY_UPLINK,
          .label="MM.*" },

        /* NOTE: CFE_EVS_CMD, CFE_SB_CMD, CS_CMD, CF_CMD are deliberately ABSENT.
           Any such command from the uplink is denied by default. This is the
           policy decision that closes POC-25 / POC-29 / POC-30 / POC-31 at L2. */
    }
};

/* L1 observes the full command MID space — NOT a per-rule subset. Every MID an
   attacker could inject to is here, so none is a blind spot. */
const uint16_t SCNG_MonitoredMids[] = {
    SCNG_MID_CFE_EVS_CMD,  SCNG_MID_CFE_SB_CMD,   SCNG_MID_CFE_TBL_CMD,
    SCNG_MID_CFE_TIME_CMD, SCNG_MID_CFE_ES_CMD,   SCNG_MID_TO_LAB_CMD,
    SCNG_MID_CI_LAB_CMD,   SCNG_MID_SCH_LAB_CMD,  SCNG_MID_MM_CMD,
    SCNG_MID_CS_CMD,       SCNG_MID_CF_CMD
};
const uint16_t SCNG_MonitoredMidsCount =
    (uint16_t)(sizeof(SCNG_MonitoredMids) / sizeof(SCNG_MonitoredMids[0]));

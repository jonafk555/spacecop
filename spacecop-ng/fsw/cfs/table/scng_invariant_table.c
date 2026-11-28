// SpaceCOP-NG — L3 invariant / sequence rules (policy as data)
// SPDX-License-Identifier: LGPL-3.0-or-later
//
// These rules catch attacks that the envelope alone cannot: multi-step evasion
// chains and cumulative/stateful conditions.

#include "scng_common.h"
#include "scng_tables.h"

const SCNG_InvariantTable_t SCNG_InvariantTable = {
    .count = 5,
    .rules = {
        /* 0: FORBID_WHILE — any MM memory operation while checksumming is
              disabled. This is the invariant at the heart of the POC-29 chain
              (disable CS -> poke memory -> re-enable CS): even the poke that
              sits *between* a legitimate disable/enable pair violates it. */
        { .enabled=1, .kind=SCNG_INV_FORBID_WHILE, .iob_id="SCNG-CS",
          .severity=SCNG_SEV_HIGH,
          .trig_mid=SCNG_MID_MM_CMD, .trig_any=1, .trig_cc=0,
          .state_bits=SCNG_STATE_CS_ENABLED, .state_set=0,
          .detail="memory write while checksumming disabled (POC-29 pattern)" },

        /* 1: TIME_DRIFT — cumulative time change > 10 s within any 1-hour window.
              Closes the POC-38 micro-increment bypass, where each ADD_ADJUST is
              individually < the 5 s baseline tolerance but together walk the
              clock arbitrarily far. */
        { .enabled=1, .kind=SCNG_INV_TIME_DRIFT, .iob_id="SCNG-DRIFT",
          .severity=SCNG_SEV_HIGH,
          .drift_window_s=3600, .drift_limit_s=10,
          .detail="cumulative time drift exceeds 10s/hour (POC-38 slow-walk)" },

        /* 2: SEQUENCE — the 3-step anti-IDS kill chain within 60 s:
              SB route disable -> EVS disable -> sensitive memory/app op.
              Each step may be individually denied by L2, but observing the
              ORDER is an unambiguous, highest-severity compromise signal. */
        { .enabled=1, .kind=SCNG_INV_SEQUENCE, .iob_id="SCNG-CHAIN",
          .severity=SCNG_SEV_CRITICAL, .n_steps=3, .seq_window_s=60,
          .steps={ { .mid=SCNG_MID_CFE_SB_CMD,  .cc=SCNG_CC_SB_DISABLE_ROUTE, .any=0 },
                   { .mid=SCNG_MID_CFE_EVS_CMD, .cc=SCNG_CC_EVS_DISABLE_APP_EVENTTYPE, .any=0 },
                   { .mid=SCNG_MID_MM_CMD,      .cc=0, .any=1 } },
          .detail="anti-IDS kill chain: SB-cut -> EVS-silence -> memory op" },

        /* 3: SEQUENCE — POC-29 CS-bypass chain within 30 s:
              CS disable-all -> MM poke -> CS enable-all. */
        { .enabled=1, .kind=SCNG_INV_SEQUENCE, .iob_id="SCNG-CSEVADE",
          .severity=SCNG_SEV_HIGH, .n_steps=3, .seq_window_s=30,
          .steps={ { .mid=SCNG_MID_CS_CMD, .cc=SCNG_CC_CS_DISABLE_ALL, .any=0 },
                   { .mid=SCNG_MID_MM_CMD, .cc=SCNG_CC_MM_POKE,        .any=0 },
                   { .mid=SCNG_MID_CS_CMD, .cc=SCNG_CC_CS_ENABLE_ALL,  .any=0 } },
          .detail="checksum-bypass sequence: disable CS -> poke -> re-enable CS" },

        /* 4: REQUIRE_STATE — ES app-start must occur inside a maintenance
              window. Defense-in-depth alongside the envelope's state gate;
              catches POC-28 nominal-ops code loading. */
        { .enabled=1, .kind=SCNG_INV_REQUIRE_STATE, .iob_id="SCNG-ESWIN",
          .severity=SCNG_SEV_HIGH,
          .trig_mid=SCNG_MID_CFE_ES_CMD, .trig_any=0, .trig_cc=SCNG_CC_ES_START_APP,
          .state_bits=SCNG_STATE_MAINTENANCE,
          .detail="app start outside authorized maintenance window (POC-28)" },
    }
};

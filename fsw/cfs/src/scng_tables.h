// SpaceCOP-NG — table & config externs
// SPDX-License-Identifier: LGPL-3.0-or-later
//
// scng_tables.h — declares the policy data the NG core binds at init:
//   - the legitimate command envelope (L2)
//   - the invariant / sequence rules (L3)
//   - the set of command MIDs to observe (L1)
//
// These are plain consts for the demonstrator (bound directly, no CFE_TBL load).
// To make them operator-updatable in flight, wrap each in CFE_TBL_FILEDEF and
// load via CFE Table Services exactly as the baseline does for its two tables.

#ifndef SCNG_TABLES_H
#define SCNG_TABLES_H

#include "scng_common.h"

extern const SCNG_EnvelopeTable_t  SCNG_EnvelopeTable;
extern const SCNG_InvariantTable_t SCNG_InvariantTable;

/* Full set of command MIDs L1 subscribes to (default-observe-everything). */
extern const uint16_t SCNG_MonitoredMids[];
extern const uint16_t SCNG_MonitoredMidsCount;

#endif /* SCNG_TABLES_H */

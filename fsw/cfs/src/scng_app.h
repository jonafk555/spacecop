// SpaceCOP-NG — standalone cFS app entry point
// SPDX-License-Identifier: LGPL-3.0-or-later
//
// scng_app.h
//
// SpaceCOP-NG can run two ways:
//   (A) folded into the baseline SpaceCOP app via SCNG_Init() (see README), or
//   (B) as its own self-contained cFS app (this entry point).
//
// Mode (B) exists because the NG core depends ONLY on cFE core + OSAL — unlike
// the full baseline, which pulls in app headers (thruster, cam, ML, kernel)
// that a stock cFS tree does not have. That makes NG buildable and loadable on
// its own for live integration testing.

#ifndef SCNG_APP_H
#define SCNG_APP_H

/* cFS application entry point. Referenced by name from cfe_es_startup.scr:
   CFE_APP, spacecop_ng, SCNG_AppMain, SPACECOP_NG, 90, 16384, 0x0, 0; */
void SCNG_AppMain(void);

#endif /* SCNG_APP_H */

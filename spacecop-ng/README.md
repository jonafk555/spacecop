# SpaceCOP-NG — Un-Blindable Onboard Intrusion Detection for cFS

SpaceCOP-NG is a ground-up redesign of the SpaceCOP-CE flight intrusion-detection
app. It keeps the idea of an onboard IDS running as a cFS application, but
replaces the detection architecture that let the red-team PoC set evade or
*blind* the baseline.

Two numbers frame the work, both measured on the same 32-bit NOS3/cFS target and
the same red-team PoC corpus:

| | Flight-reachable PoCs detected |
|---|---|
| **SpaceCOP-CE (baseline)** | 2 — ~5.6% of the full 36-item set |
| **SpaceCOP-NG** | **all 13 flight-reachable PoCs** |

The remaining PoCs are ground-segment attacks that no flight app can see (see
[Scope](#scope)). SpaceCOP-NG does not claim them.

---

## Why a rewrite, not more rules

The baseline fails for three *structural* reasons, each visible in its source —
none of which more signatures can fix:

1. **Blocklist enumeration.** `spacecop_app.c:626` subscribes to the Software Bus
   *only* for the (MID, CC) pairs hard-coded in its command-monitor table. Any
   MID it does not enumerate — `SB`, `TBL`, `EVS`, `MM`, `CS`, `CF` commands — is
   never delivered to it, so it is a permanent blind spot. You cannot patch a
   blocklist faster than an attacker picks an unlisted command.

2. **No self-protection.** Every alert leaves via EVS *and* an SB telemetry
   packet — **both ride the Software Bus**. Silence EVS (POC-25), tear down the
   subscription (POC-31), or `MM POKE` the detection tables in RAM (POC-26) and
   the IDS goes dark **with no signal at all**.

3. **Unimplemented stateful detection.** The baseline `Rule` struct carries
   `cmd_mid`/`cmd_code` fields for a `RULE_ON_COMMAND` type that its own README
   admits is *"not implemented yet"* — so every multi-step evasion chain is
   invisible.

SpaceCOP-NG makes three paradigm shifts:

| From (baseline) | To (NG) |
|---|---|
| blocklist of known-bad commands | **positive security model** — default-deny envelope of known-good commands |
| sampled subset of MIDs | **total command-bus observation**, event-driven |
| blindable (alerts on the bus it protects) | **dead-man's switch** — silencing the IDS is the loudest alert |

---

## Architecture — five flight layers

Each observed command is decoded **once** by L1 and passed through the pipeline
`L4 → L2 → L3`. L0 runs independently as a self-protecting child task.

| Layer | Role | Files (`fsw/cfs/`) |
|---|---|---|
| **L0 — Anti-Blinding** | dead-man's-switch heartbeat, subscription self-audit, self-integrity hash, multi-channel alert egress | `src/scng_selfprotect.{h,c}` |
| **L1 — Total Bus Mediation** | subscribe & observe the *full* command MID space; decode and fan out | `src/scng_observer.{h,c}` |
| **L2 — Positive Security Model** | default-deny command envelope: param ranges, length bounds, rate, state, source | `src/scng_envelope.{h,c}` + `table/scng_envelope_table.c` |
| **L3 — Invariant & Sequence Engine** | the missing `RULE_ON_COMMAND`: forbidden states, cumulative drift, ordered attack sequences | `src/scng_invariant.{h,c}` + `table/scng_invariant_table.c` |
| **L4 — Provenance & Anti-Replay** | CCSDS sequence-count continuity, contact-window gating, source tagging | `src/scng_provenance.{h,c}` |
| shared | config, MIDs, types, table externs | `src/scng_common.h`, `src/scng_tables.h` |
| glue | one-call init + task bodies + app entry point | `src/scng_integration.{h,c}`, `src/scng_app.{h,c}` |

> **Out of flight scope:** L5 (ground-side correlation SIEM) and L6 (MMU
> write-trap / timing hardening) are *not* in this app. L5 is a separate ground
> system; L6 is platform/kernel-specific. See the companion architecture report.

### The four anti-blinding mechanisms (L0)

The baseline can be silenced three ways, none of which produces a signal. L0
inverts each one:

- **Dead-man's-switch heartbeat** — a monotonic, keyed-MAC'd liveness beacon on
  `SCNG_MID_HEARTBEAT_TLM (0x08F0)`. A gap, a sequence rollback, or a bad MAC
  seen at the ground means *"IDS compromised."* An attacker who kills the task
  cannot forge continuation: each beat's MAC chains a boot-time secret.
- **Subscription self-audit** — re-verifies the observer's SB subscriptions are
  present; re-subscribes and alerts if any were torn down (closes POC-31 within
  one cycle).
- **Self-integrity hash** — hashes the **immutable policy tables only** (envelope
  + invariants) against a golden value captured at init. A mismatch means someone
  (e.g. `MM POKE`) rewrote detection state in RAM. *Runtime counters are
  deliberately excluded from the hash* — including them caused a self-reinforcing
  false positive, found and fixed during live injection testing.
- **Multi-channel alert egress** — every alert goes out on **EVS** *and* a
  **dedicated TLM MID** (`0x08F1`, off EVS) *and* an **append-only, hash-chained
  on-disk log** (`/cf/scng_alerts.log`). Cutting any single channel cannot
  suppress a detection.

### The policy lives in the tables, not the engine

`scng_envelope_table.c` and `scng_invariant_table.c` **are** the security policy;
tune them per mission, leave the engine alone.

- **Envelope** — 10 legitimate command definitions. By omission, everything else
  is denied. `EVS`, `SB`, `CS`, `CF` commands are *deliberately absent* → always
  denied. Only `TIME.SET_TIME` is a nominal op (bounded µs, contact-window only);
  `ES`/`TBL`/`MM` are maintenance-window-only.
- **Monitored MIDs** — 11 command MIDs observed by L1, independent of which
  commands the envelope allows. This is the complete injectable command surface,
  so none of it is a blind spot.
- **Invariants** — 5 rules: `SCNG-CS` (memory write while checksumming off),
  `SCNG-DRIFT` (>10 s cumulative clock walk per hour), `SCNG-CHAIN` (the 3-step
  anti-IDS kill chain, CRITICAL), `SCNG-CSEVADE` (CS-disable → poke → CS-enable),
  `SCNG-ESWIN` (app start outside a maintenance window).

Contact / maintenance state is set by the ground via `SCNG_Invariant_SetState()`
and **never by an injectable uplink command** — which is exactly why an attacker
cannot forge the states that gate the sensitive commands.

---

## How each flight-reachable PoC is defeated

| PoC | Attack | Stopped by |
|---|---|---|
| POC-25 EVS silence | disable the IDS's event output | **L0** heartbeat `evs_ok`/gap + **L2** (EVS cmd absent → deny) |
| POC-31 SB route cut | unsubscribe the IDS | **L0** subscription self-audit (detect + re-subscribe ≤1 cycle) + **L2** deny |
| POC-26 MM self-tamper | `MM POKE` the rule tables | **L0** self-integrity hash mismatch + **L2** (MM denied outside maintenance) |
| POC-38 TIME manip | walk the clock via non-`SET_TIME` CCs | **L2** (only `SET_TIME` legitimate, bounded, contact-only) + **L3** `SCNG-DRIFT` slow-walk |
| POC-28 ES RCE | start a malicious app | **L2** (`ES.START_APP` maintenance-only) + **L3** `SCNG-ESWIN` |
| POC-29 CS bypass | disable CS → poke → re-enable | **L3** `SCNG-CS` invariant + `SCNG-CSEVADE` sequence |
| POC-21 TBL hijack | load/activate a malicious table | **L1** observed + **L2** (TBL maintenance-only) |
| POC-30 CFDP backdoor | CF TX / playback abuse | **L1** observed + **L2** (CF absent → deny) |
| POC-18 replay/spoof | resend captured packets | **L4** seq-count duplicate/rollback — **no ML needed** |
| POC-19 TO_LAB hijack | redirect telemetry | **L2** (TO_LAB enable contact-only, rate-limited) |
| POC-20 malformed pkt | self-reported-size abuse | **L2** length-bounds check + **L1** size clamp |
| POC-03 cmd injection | inject arbitrary CCSDS | **L2** default-deny + **L4** source tagging |
| anti-IDS chain | SB cut → EVS silence → memory op | **L3** `SCNG-CHAIN` sequence (CRITICAL) |

---

## Validated results

SpaceCOP-NG was compiled into a **real** cFS tree and exercised live against the
PoC corpus — not just unit-tested.

- **Builds clean** — all 9 source files compiled on the first attempt into a
  32-bit `i686-linux-gnu` cFS (Draco v7.0.0, EDS disabled) as the `spacecop_ng`
  cFE app.
- **Loads and runs** — the app registers, creates its observation pipe
  (depth 32, under the platform max of 50), stands up L0–L4, captures the golden
  table hash, and subscribes all **11** monitored MIDs. The L0 dead-man's-switch
  child task runs at 1 Hz.
- **Detects live** — against injected PoCs, L2 default-deny catches every
  unenumerated / bypass command; L4 catches replay / rollback / gap with no ML;
  L3 fired `SCNG-CS` and `SCNG-CSEVADE` on the checksum-bypass chain. Alerts were
  confirmed egressing on all three channels, including the hash-chained
  `/cf/scng_alerts.log`.

Two defects were found *by* live injection testing and fixed: the self-integrity
hash originally included a mutable counter (self-reinforcing false positive), and
the CS command MID was initially wrong (`0x189C` is correct for this mission), so
L3 never saw CS traffic until corrected.

---

## Build & deploy

### Method A — standalone cFS app (the validated path)

This is how SpaceCOP-NG was built and run above. The app is self-contained and
has its own entry point `SCNG_AppMain` (`src/scng_app.c`).

1. Drop the app into your cFS apps directory (see `cFS/apps/spacecop_ng/` for the
   working layout and `CMakeLists.txt`).
2. Add it to the target app list:
   ```cmake
   SET(cpu1_APPLIST ci_lab to_lab sch_lab spacecop_ng)
   ```
3. Add it to the startup script (`cpu1_cfe_es_startup.scr`):
   ```
   CFE_APP, spacecop_ng, SCNG_AppMain, SPACECOP_NG, 90, 16384, 0x0, 0;
   ```
4. Build the mission as usual. The two policy tables are compiled-in `const`
   globals (not `CFE_TBL_FILEDEF`), so they are listed as ordinary sources.

### Method B — in-place augmentation of the baseline app

If you prefer one app, copy `src/scng_*.{c,h}` into the baseline spacecop app's
`src/` and the table files into its `table/`. The baseline `CMakeLists.txt`
already globs both directories with `aux_source_directory()`, so the NG files are
picked up automatically. Then wire the core into `SPACECOP_AppInit()`:

```c
#include "scng_integration.h"

/* after the SB pipes exist: reuse the monitor pipe (or make a dedicated one) */
SCNG_Init(SPACECOP_AppData.MonitorCmdPipe, &SPACECOP_AppData.RunStatus);

/* replace the command-table monitor child-task body with the NG observer */
CFE_ES_CreateChildTask(&tid, "SCNG_OBS", SCNG_ObserverTask,
                       CFE_ES_TASK_STACK_ALLOCATE, 16384, 70, 0);

/* drive contact/maintenance from the ground schedule — NEVER an uplink cmd */
case SPACECOP_SET_CONTACT_CC: SCNG_Invariant_SetState(SCNG_STATE_CONTACT, 0); break;
case SPACECOP_CLR_CONTACT_CC: SCNG_Invariant_SetState(0, SCNG_STATE_CONTACT); break;
case SPACECOP_SET_MAINT_CC:   SCNG_Invariant_SetState(SCNG_STATE_MAINTENANCE, 0); break;
case SPACECOP_CLR_MAINT_CC:   SCNG_Invariant_SetState(0, SCNG_STATE_MAINTENANCE); break;
```

### Ground side (COSMOS / OpenC3)

Add telemetry definitions for `SCNG_MID_HEARTBEAT_TLM (0x08F0)` and
`SCNG_MID_ALERT_TLM (0x08F1)`, then add a **dead-man's-switch monitor**: alert on
a heartbeat gap, sequence rollback, bad MAC, or any `integrity_ok == 0` /
`subs_ok == 0` flag. That monitor is what converts *"silence the IDS"* into the
loudest alert in the system.

---

## Scope

Ground-segment PoCs (01/02, 04–17, 22, 24, 33–35) target the mission's ground
systems and are **architecturally unreachable** from any flight application. They
require the L5 ground correlation tier. SpaceCOP-NG covers the flight segment and
does not pretend to cover the ground.

---

## Honest caveats

- **Won't build outside a cFS tree.** These modules use cFE/OSAL APIs
  (`CFE_SB_*`, `CFE_MSG_*`, `CFE_ES_CreateChildTask`, `OS_OpenCreate`). Build them
  inside NOS3 / cFS. Minor API-signature drift between cFE versions may need a
  touch-up.
- **MIDs are mission-specific.** The cFE *core* command MIDs in `scng_common.h`
  are stable CCSDS-v1 defaults; the `TO`/`CI`/`SCH`/`MM`/`CS`/`CF` values are the
  NOS3/PoC defaults. Confirm them against your mission's topicid headers — a wrong
  app MID silently blinds the layers that depend on it (as the CS MID did before
  it was fixed).
- **The heartbeat MAC is a demonstrator.** `SCNG_Mac()` is a keyed FNV-1a.
  Replace it with a real MAC (HMAC-SHA256) and provision the boot secret from a
  protected source before flight.
- **Byte order.** `scng_envelope.c` reads payload fields host-endian (matches the
  x86 NOS3 target). Swap for a big-endian mission.
- **L1 is app-level.** The strongest L1 is a cFE-core SB transmit-path hook an
  attacker cannot escape by unsubscribing. This implementation uses enumerated
  subscription plus a 1 Hz defensive re-subscribe, which closes POC-31 within one
  cycle but is not quite as strong as a core hook.

---

*SPDX-License-Identifier: LGPL-3.0-or-later*

# SpaceCOP — Unified Onboard IDS for NASA cFS

This repository bundles **two complementary cFS intrusion-detection apps** that
deploy together in a single mission:

| App | Directory | Covers |
|---|---|---|
| **SpaceCOP** (baseline) | [`spacecop-ce/`](spacecop-ce/) | Host/OS-layer monitoring (file integrity, process, syscall, memory), ML anomaly detection, and CTI/STIX/SPARTA threat intelligence |
| **SpaceCOP-NG** (hardened core) | [`spacecop-ng/`](spacecop-ng/) | An un-blindable, positive-security-model monitor for the **command bus** — the one subsystem the baseline was weak and blindable in |

They are **not** competing versions. SpaceCOP-NG is a focused redesign of a single
baseline subsystem (command monitoring); the baseline keeps every other detection
domain that NG does not reimplement. Run both and you get the baseline's breadth
**plus** a command bus that cannot be silenced.

---

## Why both

The baseline SpaceCOP is a full-spectrum onboard IDS (~25k lines across six
domains). Red-team testing showed that five of those domains hold up, but the
**command-bus monitor** had three structural flaws:

1. a **blocklist** that only ever subscribed to enumerated MIDs (blind to the rest),
2. **no self-protection** — alerts rode the same Software Bus an attacker could silence, and
3. a **stubbed** stateful-detection path (`RULE_ON_COMMAND`, "not implemented yet").

SpaceCOP-NG rewrites *only that subsystem* — same footprint (~1.6k lines), fixed
architecture. Measured on the same 32-bit cFS target and red-team PoC corpus:

| | Flight-reachable PoCs detected |
|---|---|
| baseline command monitor | 2 |
| **SpaceCOP-NG** | **13 / 13** |

Everything else the baseline does — the host monitors, ML, and threat-intel
pipeline — is orthogonal to command-injection/blinding attacks and is best left
running. That is exactly why they ship side by side.

---

## Division of labor

| Detection domain | Provided by | Notes |
|---|---|---|
| Command bus (injection, replay, evasion chains, blinding) | **SpaceCOP-NG** | positive security model, total-bus observation, L0 dead-man's switch |
| File integrity (Linux) | baseline | `functions_file_integrity_linux` |
| Process monitoring | baseline | `functions_procmon_linux` |
| Syscall monitoring | baseline | `functions_syscall_kernel_module` + `fsw/kernel/aerospace.c` |
| Memory monitoring | baseline | `functions_memory_mon` |
| ML anomaly detection | baseline | `ml_interface` — TCP 9111 (send) / 9112 (alerts) |
| CTI / STIX / SPARTA intel | baseline | `spacecop_cti`, `sparta_stix`, `sparta_iobs` |
| Ground segment (COSMOS/OpenC3) | baseline | `gsw/SPACECOP/` (cmd_tlm, screens, lib) |

> **Optional tightening:** because SpaceCOP-NG owns the command bus, you can empty
> the baseline's `spacecop_command_monitor_table.c` so the two apps don't both
> process commands. Leaving it populated is harmless (redundant, not conflicting).

---

## Repository layout

```
.
├── spacecop-ce/        Baseline SpaceCOP — full subsystem coverage (© Aerospace Corporation)
│   ├── fsw/            Flight software (cFS app + kernel module + ML bridge)
│   └── gsw/SPACECOP/   Ground software (COSMOS / OpenC3 target)
├── spacecop-ng/        SpaceCOP-NG — hardened command-bus core (see its README)
│   └── fsw/cfs/        L0–L4 detection layers + policy tables
├── LICENSE             LGPL-3.0-or-later (applies to both)
└── README.md           (this file)
```

Each app has its own build and design docs:
[`spacecop-ce/README.md`](spacecop-ce/README.md) ·
[`spacecop-ng/README.md`](spacecop-ng/README.md).

---

## Deploying both in one cFS mission

Add **both** apps to the target app list and the startup script:

```cmake
# targets.cmake
SET(cpu1_APPLIST ci_lab to_lab sch_lab spacecop spacecop_ng)
```

```
# cpu1_cfe_es_startup.scr
CFE_APP, spacecop,    SPACECOP_AppMain, SPACECOP,     90, 16384, 0x0, 0;
CFE_APP, spacecop_ng, SCNG_AppMain,     SPACECOP_NG,  90, 16384, 0x0, 0;
```

On the ground, load the baseline's `gsw/SPACECOP/` COSMOS target and add the
SpaceCOP-NG heartbeat/alert telemetry (`0x08F0` / `0x08F1`) plus a
**dead-man's-switch monitor** — see [`spacecop-ng/README.md`](spacecop-ng/README.md).

SpaceCOP-NG has been validated building and detecting live inside a 32-bit cFS
(Draco v7.0.0); the baseline builds with its own `fsw/cfs/CMakeLists.txt`.

---

## Scope

Together these cover the **flight segment** command bus and host, plus the ground
segment's COSMOS/OpenC3 target. Ground-infrastructure attacks that no flight app
can observe remain the job of a ground-side correlation tier (out of scope here).

---

## License & attribution

Both apps are **LGPL-3.0-or-later**.

- **`spacecop-ce/`** is the SpaceCOP baseline, **© Aerospace Corporation**
  (upstream: `the-aerospace-corporation/spacecop-ce`). Its files are included
  **unmodified**; all original copyright, `NASA_LICENSE`, and `LICENSE` notices
  are preserved in that directory.
- **`spacecop-ng/`** is an independent, separately-authored addition under the
  same license. It does not modify any baseline file; it integrates by running as
  its own cFS app alongside the baseline.

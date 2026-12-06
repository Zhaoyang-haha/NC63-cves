# Netis NC63 — Unauthenticated destruction of arbitrary System V shared memory segments through an unvalidated shmid parameter

> **Status:** CVE: Not assigned (identifier requested). Vendor notification: pending. Repository published for coordinated disclosure.

## Summary

The firmware upload handlers accept a `shmid` request parameter and pass it to `shmat()` and, on several
paths, to `shmctl(shmid, IPC_RMID, 0)` without validating that the segment belongs to the upload logic. An
unauthenticated attacker can therefore destroy any System V shared memory segment on the device, including
the apmib MIB segment shared by Boa and the configuration daemons.

## Affected Product

| | |
|---|---|
| Vendor | Netis |
| Product | NC63 |
| Firmware | V3.0.0.3327 (version string reported by the device: `Netis(NC63)-V3.0.0.3327`) |
| Architecture | MIPS32 little-endian, uClibc, no PIE |
| Component | `/bin/netis.cgi`, `FUN_004144dc` (shared by `upload_fw.cgi` and `upload_config.cgi`) |
| Type | Improper Validation of Specified Quantity in Input (CWE-1284) / Uncontrolled Resource Consumption (CWE-400) |
| Authentication required | **None** |

## Root Cause

`FUN_004144dc` reads `shmid` from the request, calls `shmat(shmid, ...)` and, when the segment magic does not
match or an upload is aborted or stopped, calls `shmctl(shmid, IPC_RMID, 0)`. Disassembly anchors:
`0x414648` (isUpgrade test), `0x414690` and `0x4147e4` (`shmat`), `0x4146c4` and the stop-upload path
(`shmctl` with `cmd = 0 = IPC_RMID`). **No ownership, range or identity check is performed** on the
caller-supplied identifier. The dispatcher performs no authentication check either.

## Proof of Concept (non-destructive)

```bash
# 1) Note the current MIB segment id (any segment on the device works; this is the one to avoid in
#    an authorized test unless you intend to demonstrate the config split)
ipcs -m

# 2) Ask the upload handler to release a segment chosen by the attacker
curl -s -X POST --data-binary "shmid=<segment-id>&isUpgrade=1" \
  http://<router>/cgi-bin/upload_fw.cgi

# 3) Observe that the segment is gone
ipcs -m
```

### Observed result

The request completes without authentication and the target segment is removed. Because `apmib_init()`
creates a fresh default segment when the MIB segment is missing, the running configuration and the
configuration seen by newly started processes then diverge.

> **Evidence status.** This advisory is not accompanied by a raw log or a PoC script in this repository.
> The behaviour above is recorded from the original research run; the disassembly anchors are static
> findings and can be re-checked in any copy of the firmware. A capture showing the segment present before
> and absent after should be attached before the entry is relied upon externally.

## Impact

Unauthenticated integrity and availability attack on the configuration subsystem: after the MIB segment is
removed, new `apmib_init()` calls create a fresh default segment, so the running configuration and the
configuration seen by new processes diverge (lost settings, daemon misbehaviour). Segments owned by
unrelated services can also be destroyed.

## CVSS 3.1

`CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H` — **7.1** (researcher self-assessment).

## Relationship to existing advisories

CVE-2026-73673 concerns an unauthenticated firmware update that is accepted without a signature check —
that is an authentication and integrity question about the *image*. This advisory is about a resource
identifier that is trusted without validation and can be used to destroy segments belonging to other
subsystems. Fixing the firmware-update authentication would not remove this defect.

## Repository files

| File | Content |
|---|---|
| `README.md` | This advisory only — no PoC script or raw log is included in this repository |

## Discovery

Discovered by Zimo-666 on 2026-10-17 via static reverse engineering with Ghidra and dynamic verification on
a rehosted device (QEMU system emulation of the vendor image). Vendor notified: pending.

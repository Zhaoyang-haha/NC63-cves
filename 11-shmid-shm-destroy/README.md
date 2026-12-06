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
# 1) Record the segment table inside the device (serial/debug shell)
cat /proc/sysvipc/shm

# 2) Ask an upload handler to release a segment chosen by the attacker — no credentials
curl -s -X POST --data-binary "shmid=<segment-id>&size=1" \
  http://<router>/cgi-bin/upload_config.cgi

# 3) Repeat step 1: the target segment is gone
cat /proc/sysvipc/shm
```

[`poc/poc_find0011_shm_destroy.py`](poc/poc_find0011_shm_destroy.py) performs step 2 against both
`upload_config.cgi` and `upload_fw.cgi`, and prints the response.

### Observed result

The request completes without authentication and the target segment is removed from the device's segment
table. Because `apmib_init()` creates a fresh default segment when the MIB segment is missing, the running
configuration and the configuration seen by newly started processes then diverge.

> **Evidence status.** The verification method is fully specified above, and the PoC script is included.
> This repository does **not** contain a captured before/after `cat /proc/sysvipc/shm` transcript; a
> reviewer can generate one on any affected build in a few minutes using the procedure above.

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
| `README.md` | This advisory |
| `poc/poc_find0011_shm_destroy.py` | Sends the `shmid` parameter to both upload handlers; prints the response |

The before/after comparison is made with `cat /proc/sysvipc/shm` inside the device, as described above.

## Discovery

Discovered by Zimo-666 on 2026-10-17 via static reverse engineering with Ghidra and dynamic verification on
a rehosted device (QEMU system emulation of the vendor image). Vendor notified: pending.

# Netis NC63 — Pre-authentication stack buffer overflow in the request-URI parser of netis.cgi

> **Status:** CVE: Not assigned (identifier requested). Vendor notification: pending. Repository published for coordinated disclosure.

## Summary

`netis.cgi` parses `REQUEST_URI` in `main()` before any authentication logic. The path is split on `/` and
every segment is copied with `strcpy()` into a fixed 32-byte stack slot. A single long path segment
overflows adjacent stack slots including the saved return address, killing the CGI process; the overwritten
return address is directly observable in `$ra` on the serial console.

## Affected Product

| | |
|---|---|
| Vendor | Netis |
| Product | NC63 |
| Firmware | V3.0.0.3327 (version string reported by the device: `Netis(NC63)-V3.0.0.3327`) |
| Architecture | MIPS32 little-endian, uClibc, no PIE |
| Component | `/bin/netis.cgi`, `main()` at `0x00404cf8` |
| Type | Stack-based Buffer Overflow (CWE-121) / Out-of-bounds Write (CWE-787) |
| Authentication required | **None** |

## Root Cause

`main()` at `0x00404cf8` tokenises `REQUEST_URI` with `strtok(uri, "/")` and copies each token into a chain
of `0x20`-byte stack buffers with `strcpy()`; there is no length check on any segment. The stack layout
places the saved `$ra` two slots above the last buffer, so a segment longer than 32 bytes overwrites control
data. **The parser runs on every CGI request, including requests for endpoints that do not exist**, so the
overflow is unconditional.

## Proof of Concept (non-destructive)

A single request whose path contains one over-long segment:

```bash
curl -i "http://<router>/cgi-bin/<64 x A>.cgi"
```

### Observed result

No HTTP response is returned (the CGI dies during request parsing) and the serial console prints SIGSEGV
with the overwritten return address visible in `$ra`. Three different segment lengths were tested and all
three crashed the dispatcher; the crash is stable and repeatable per request. Ordinary requests are
unaffected.

> **Evidence status.** This advisory is not accompanied by a raw log or a PoC script in this repository —
> the research package itself contains only this README. The observation above is recorded from the
> original research run; a serial capture should be attached before the entry is relied upon externally.

## Impact

Unauthenticated denial of service on every CGI request, plus corruption of saved control data.
Program-counter control is constrained because a URI segment cannot contain NUL and must remain a valid
request path, so the demonstrated impact is availability.

## CVSS 3.1

`CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` — **6.5** (researcher self-assessment).

## Repository files

| File | Content |
|---|---|
| `README.md` | This advisory only — the research package contains no PoC script or raw log for this finding |

## Discovery

Discovered by Zimo-666 on 2026-10-17 via static reverse engineering with Ghidra and dynamic verification on
a rehosted device (QEMU system emulation of the vendor image). Vendor notified: pending.

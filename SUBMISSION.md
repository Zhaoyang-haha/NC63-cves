# VulDB Submission Sheet — Netis NC63 V3.0.0.3327

Four entries. Submit **one at a time** (fill, click Add, start a new form). Each entry has exactly the
six fields the form asks for. `Description` is plain text — the form disables markup, so paste the block
verbatim without the fence.

---

## ENTRY 1 — NC63-F1

### Vendor
```
Netis
```

### Product
```
NC63
```

### Version or Commit
```
V3.0.0.3327
```

### Vulnerability Class
```
Missing Authentication for Critical Function (CWE-306)
```

### Description
```
An authentication bypass vulnerability was discovered in Netis NC63 firmware V3.0.0.3327. The Boa web server forwards every request whose path ends in ".cgi" to the netis.cgi dispatcher without an authorization check. One of the dispatched endpoints is a hidden diagnostic handler whose name is the Base64 encoding of "mptoolenable". Requesting it starts the BusyBox telnet daemon on TCP/23 with root privileges, and the diagnostic account then provides a uid=0 shell. Root cause: The dispatch table at 0x00434080 pairs endpoint names with handlers; the entry for "bXB0b29sZW5hYmxl.cgi" points to FUN_0040e460. FUN_0040e460 never reads /tmp/boa_auth (the flag the rest of the CGI uses as its authentication state) and calls system() with the telnetd start-up command. Because boa routes every *.cgi path to netis.cgi before any authorization logic, the handler is reachable by anyone who can open TCP/80. Impact: Any host that can reach the management interface obtains full root control without credentials: persistent firmware modification, traffic interception, lateral movement. LAN vector (AV:A) is scored; if the interface is exposed to WAN, AV:N applies and the score becomes 9.8. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8). A non-destructive proof of concept and the full technical analysis are published in the advisory linked below.
```

### Advisory / Exploit / Proof-of-Concept
```
https://github.com/Zhaoyang-haha/NC63-cves/tree/main/01-mptoolenable-telnet-backdoor
```

---

## ENTRY 2 — NC63-F3

### Vendor
```
Netis
```

### Product
```
NC63
```

### Version or Commit
```
V3.0.0.3327
```

### Vulnerability Class
```
Stack-based Buffer Overflow (CWE-121)
```

### Description
```
A stack-based buffer overflow vulnerability was discovered in Netis NC63 firmware V3.0.0.3327. The generic MIB value parser FUN_0040f7f4 copies attacker-controlled POST values into a stack buffer with strcpy() for several MIB types, and uses width-less sscanf("%s") for another type, without any length validation. The saved return address is reachable from the request body, so a 404-byte value controls it. The instruction pointer was set to 0x44444444 (four attacker-supplied "D" bytes) in our test. Root cause: skk_set.cgi dispatches named actions to FUN_0040f7f4(params, action, mib_table, pMib). For the IPv4/IPv6 MIB types the function performs strcpy(dst, value) into a stack buffer with the value taken verbatim from the POST body; for type 0xc it uses width-less sscanf("%s"). No length or character validation is applied, and the POST body is not URL-decoded for binary bytes, so the write content is fully attacker-controlled. The dispatcher chain performs no authentication check and the handler never reads /tmp/boa_auth. Impact: Unauthenticated remote code execution as root. The web stack runs as root; the binaries are non-PIE and libuClibc/libapmib are mapped at fixed addresses, so a ret2libc/ret2system chain is practical. The only length limit is the request size. This is a different action and parameter from CVE-2026-76071 (ipFilterList=mod / destHost, a width-less sscanf sink): here the action is lan_ip_set=mod and the value reaches a strcpy sink through lanIpAddr. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8). A non-destructive proof of concept and the full technical analysis are published in the advisory linked below.
```

### Advisory / Exploit / Proof-of-Concept
```
https://github.com/Zhaoyang-haha/NC63-cves/tree/main/03-http-param-parser-overflow
```

---

## ENTRY 3 — NC63-F4

### Vendor
```
Netis
```

### Product
```
NC63
```

### Version or Commit
```
V3.0.0.3327
```

### Vulnerability Class
```
OS Command Injection (CWE-78)
```

### Description
```
An OS command injection vulnerability was discovered in Netis NC63 firmware V3.0.0.3327. The Wake-on-LAN handler FUN_0040f0f0 and the WPS-PIN handler FUN_0040e758 build shell command lines with sprintf() from the wakeup_mac / pin_host request parameters and execute them with system(). Neither handler validates the parameter format nor escapes shell metacharacters, so an unauthenticated attacker can append arbitrary commands that run as root. Root cause: FUN_0040f0f0 formats a WoL command using wakeup_mac and calls system(); FUN_0040e758 does the same with pin_host for the WPS PIN. The dispatch chain FUN_004138a0 -> FUN_004134c8 performs no authentication check and the handlers do not read /tmp/boa_auth, so a request without any cookie reaches the sink. Impact: Unauthenticated remote code execution as root, i.e. complete device compromise. The same endpoint also exposes the WPS handler, giving two independent injection points. These handlers apply no input filter at all, unlike the diagnostics handler in a separate advisory, so fixing one does not fix the others. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8). A non-destructive proof of concept and the full technical analysis are published in the advisory linked below.
```

### Advisory / Exploit / Proof-of-Concept
```
https://github.com/Zhaoyang-haha/NC63-cves/tree/main/04-wakeup-wps-command-injection
```

---

## ENTRY 4 — NC63-F5

### Vendor
```
Netis
```

### Product
```
NC63
```

### Version or Commit
```
V3.0.0.3327
```

### Vulnerability Class
```
OS Command Injection (CWE-78)
```

### Description
```
An OS command injection vulnerability was discovered in Netis NC63 firmware V3.0.0.3327. The diagnostics handler FUN_0040ee48 embeds the IpAddr request parameter into a ping or traceroute command line that is executed with system(). The only protection is an incomplete blacklist of shell metacharacters that does not reject ";", "&&", backticks or $(), so an unauthenticated attacker can run arbitrary commands as root. Both the ping (type=1) and traceroute (type=2) branches are affected. Root cause: FUN_0040ee48 builds "ping -c 4 %s" / "traceroute %s" with IpAddr via sprintf and calls system(). A small blacklist is applied beforehand, but it is incomplete: command separators and command substitution survive it. No authentication check exists in the skk_set dispatch chain, and the handler never reads /tmp/boa_auth. Impact: Unauthenticated remote code execution as root through a normal management function. Because the diagnostics page is a regular feature, it is likely reachable through any WAN-side exposure as well. This is a different handler and parameter from the Wake-on-LAN / WPS-PIN advisory, and it is guarded by a filter that those handlers do not have, so fixing one does not fix the others. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8). A non-destructive proof of concept and the full technical analysis are published in the advisory linked below.
```

### Advisory / Exploit / Proof-of-Concept
```
https://github.com/Zhaoyang-haha/NC63-cves/tree/main/05-tools-ping-injection
```

---

## Checkboxes

| Box | When to tick |
|---|---|
| `Request a CVE for this new vulnerability` | Tick on all four |
| Prerequisite (1) — **Vendor contacted beforehand** | Tick **only after** the vendor e-mail has been sent and the sent page captured |
| Prerequisite (2) — no CVE assigned yet | Satisfied |
| Prerequisite (3) — not submitted to another CNA | Satisfied |

---

## Before submitting

1. **Confirm `V3.0.0.3327` is still the latest firmware** on the vendor support page. If a newer build
   exists, write `through V3.0.0.3327` — the wording the existing CVE-2026-76070 / 76071 records use.
2. **Verify the two figures in Entry 1's root cause.** Internal notes give conflicting counts for the
   dispatch table (16 entries / index 6 versus 10 endpoints / index 5). The description above refers to the
   entry by endpoint name so it holds either way, but the correct figures should be confirmed in Ghidra
   before anything cites an index.
3. **Verify Entry 2's frame geometry.** The tested PoC uses a 404-byte payload (saved `$ra` at offset 400);
   an earlier static read gave a 128-byte buffer with `$ra` at 296. The description quotes only the tested
   payload length.
4. **Keep the descriptions above in sync with the repository.** Each advisory's `README.md` carries the
   same technical facts; a reviewer may compare them.

---
---

# Additional entries — NC63-F2, F7, F9, F11

## ENTRY 5 — NC63-F2

### Vendor
```
Netis
```

### Product
```
NC63
```

### Version or Commit
```
V3.0.0.3327
```

### Vulnerability Class
```
Stack-based Buffer Overflow (CWE-121)
```

### Description
```
A stack-based buffer overflow vulnerability was discovered in Netis NC63 firmware V3.0.0.3327. Before any authentication logic, main() of netis.cgi splits REQUEST_URI on "/" with strtok() and copies each segment into a fixed 32-byte stack buffer with strcpy(), without a length check. A segment longer than 32 bytes overwrites adjacent stack slots including the saved return address, and the process dies during request parsing. Root cause: main() at 0x00404cf8 tokenises the URI and performs successive strcpy() calls into a chain of 0x20-byte stack buffers. The stack layout places the saved $ra two slots above the last buffer. The crash registers show the overwritten return address built from the attacker bytes. The parse happens on every CGI request, including requests for endpoints that do not exist, so the overflow is unconditional. Impact: Unauthenticated denial of service on every CGI request, plus corruption of saved control data. Program-counter control is constrained because a URI segment cannot contain NUL and must remain a valid request path, so the demonstrated impact is availability. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (6.5). A non-destructive proof of concept and the full technical analysis are published in the advisory linked below.
```

### Advisory / Exploit / Proof-of-Concept
```
https://github.com/Zhaoyang-haha/NC63-cves/tree/main/02-main-uri-parser-overflow
```

---

## ENTRY 6 — NC63-F7

### Vendor
```
Netis
```

### Product
```
NC63
```

### Version or Commit
```
V3.0.0.3327
```

### Vulnerability Class
```
Stack-based Buffer Overflow (CWE-121)
```

### Description
```
A stack-based buffer overflow vulnerability was discovered in Netis NC63 firmware V3.0.0.3327. The port forwarding handler FUN_004123c4 concatenates five request fields (ipAddr, proto, extPort, intPort and the Base64-decoded comment) into a 128-byte stack buffer with unguarded strcpy() calls. The saved return address lies 296 bytes above the buffer. A single long field overflows the frame, and the CGI dies inside the handler with a wild write. Root cause: FUN_004123c4 builds the record in a 0x180-byte frame: strcpy(dst, ipAddr), then appends proto, extPort, intPort and finally the decoded comment with further strcpy() calls. The buffer starts at $fp+0x54, the saved $fp is at 292 and the saved $ra at 296. The comment decoder FUN_00402bd4 also has no output bound, so the final copy length is attacker-controlled. Impact: Unauthenticated denial of service and corruption of saved control data with attacker bytes. The handler is one of the most reachable surfaces of the device. Code execution is not claimed because the saved return address was not controlled in testing. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (6.5). A serial-console capture showing the fault inside the handler and the full technical analysis are published in the advisory linked below.
```

### Advisory / Exploit / Proof-of-Concept
```
https://github.com/Zhaoyang-haha/NC63-cves/tree/main/07-portfw-stack-overflow
```

---

## ENTRY 7 — NC63-F9

### Vendor
```
Netis
```

### Product
```
NC63
```

### Version or Commit
```
V3.0.0.3327
```

### Vulnerability Class
```
Stack-based Buffer Overflow (CWE-121)
```

### Description
```
A stack-based buffer overflow vulnerability was discovered in Netis NC63 firmware V3.0.0.3327. The firmware contains its own Base64 encoder FUN_00402f84 which writes four output bytes for every three input bytes and takes no destination-capacity argument. Five call sites pass strings whose length is attacker- or driver-controlled into fixed-size stack buffers of 68, 64, 256, 64 and 64 bytes. The strongest site encodes the SSID into a 68-byte buffer that sits only 76 bytes below the saved return address, so an SSID of 58 bytes or more overwrites it. Root cause: FUN_00402f84(dst, src, n) always emits 4*ceil(n/3) bytes and cannot fail. Call sites: FUN_00408c7c (skk_get wlanInfo) encodes the SSID into a 68-byte buffer at $fp+0x228; FUN_0040b138 (arpList) into 64 bytes; a getter case 0x10 into 256 bytes; FUN_00411aac (dhcpRsvdIpList=keep_all) into 64 bytes; FUN_00413a50 (skk_survey) into 64/96 bytes. The SSID write path (quick_set) performs a plain strcpy into the MIB without checking the 32-byte field, so the length is fully attacker-controlled. Impact: Unauthenticated memory corruption in a root process with attacker-controlled content, plus a demonstrated dereference of attacker bytes. Where a long SSID survives the write path, the getter reaches its saved return address (58-byte threshold). This is the encoder FUN_00402f84, the opposite direction from CVE-2026-76070 which concerns the decoder FUN_00402bd4; the two functions are distinct and a patch to one does not affect the other. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (6.5). A serial-console crash capture, disassembly notes and the full technical analysis are published in the advisory linked below.
```

### Advisory / Exploit / Proof-of-Concept
```
https://github.com/Zhaoyang-haha/NC63-cves/tree/main/09-base64-encoder-stack-overflow
```

---

## ENTRY 8 — NC63-F11

### Vendor
```
Netis
```

### Product
```
NC63
```

### Version or Commit
```
V3.0.0.3327
```

### Vulnerability Class
```
Improper Validation of Specified Quantity in Input (CWE-1284)
```

### Description
```
An input validation vulnerability was discovered in Netis NC63 firmware V3.0.0.3327. The firmware upload handlers accept a shmid request parameter and pass it to shmat() and, on several paths, to shmctl(shmid, IPC_RMID, 0) without validating that the segment belongs to the upload logic. An unauthenticated attacker can therefore destroy any System V shared memory segment on the device, including the apmib MIB segment shared by boa and the configuration daemons. Root cause: FUN_004144dc (shared by upload_fw.cgi and upload_config.cgi) reads "shmid" from the request, calls shmat(shmid, ...) and, when the segment magic does not match or the upload is aborted, calls shmctl(shmid, IPC_RMID, 0). Disassembly anchors: 0x414648 (isUpgrade test), 0x414690 and 0x4147e4 (shmat), 0x4146c4 and the stop-upload path (shmctl with cmd=0=IPC_RMID). No ownership, range or identity check is performed. Impact: Unauthenticated integrity/availability attack on the configuration subsystem: after the MIB segment is removed, new apmib_init() calls create a fresh default segment, so the running configuration and the configuration seen by new processes diverge (lost settings, daemon misbehaviour). Segments owned by unrelated services can also be destroyed. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H (7.1). A non-destructive proof of concept and the full technical analysis are published in the advisory linked below.
```

### Advisory / Exploit / Proof-of-Concept
```
https://github.com/Zhaoyang-haha/NC63-cves/tree/main/11-shmid-shm-destroy
```

---

## Note on evidence coverage for entries 5–8

| Entry | PoC script in repo | Raw capture in repo |
|---|---|---|
| 5 (F2) | no | no — README states this explicitly |
| 6 (F7) | yes — `poc/poc_find0007_portfw.py` | yes — serial-console excerpt |
| 7 (F9) | yes — `poc/poc_find0009_encoder_overflow.py` | yes — crash excerpt + disassembly notes |
| 8 (F11) | yes — `poc/poc_find0011_shm_destroy.py` | no capture; `cat /proc/sysvipc/shm` procedure documented |

Only entry 5 (F2) has neither a script nor a capture, and its advisory says so rather than implying
evidence that is not present. Entries 6–8 were rebuilt from the original research material, including the
scripts and captures.

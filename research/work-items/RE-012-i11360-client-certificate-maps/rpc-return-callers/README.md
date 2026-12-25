# RE-012 #11360 | Both direct consumers of the B2 request result

Node runtime and transport, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9d5466a6c20b7b2a369e133149eb21a597f134f8.

## Evidence

Change types: non-ui

Proof of change: rpc-return-clock ended at ret. A .text E8 rel32 scan
finds two calls to 0x5a6a640, both in ELF VA FDE [0x5a82670,0x5a89535).
[Native replay](native.txt) records FDE hashes and visited instruction
bytes. The caller and callee agree on the same state byte in each case.

| Call VA | Child offset | Child +0xd88 in parent | Result at RSP+ | Parent bytes set to 1 | Exclusive stop |
|---|---|---|---|---|---|
| 0x5a83698 | 0x1fa8 | 0x2d30 | 0x1420 | 0x2d38, 0x2d48 | 0x5a83fae |
| 0x5a85a2c | 0x2c0 | 0x1048 | 0x5c0 | 0x1050 | 0x5a86464 |

Tag 0x2f passes the 0x45 check. The callee wrote state 1, so both
branches testing for 3 skip nested cleanup. Neither takes the 0x44
arm. Both reassemble the complete record at caller RSP+0x40 including
the diagnostic pointer and length. Only the first calls 0x5a45c10
with parent+0x1ef8 on this segment.

Test results: [frames.log](frames.log) gives prior case index, error,
call, state offset, stop, decimal boundary argument offsets and three
alternate PCs. Substitute tag 0x45, tag 0x44 or child state 3 with
original tag respectively. Stop at each alternate edge before any
variant-specific interpretation. These are synthetic controls.

Runtime logs: [offline.log](offline.log) records 72 exact transfers
and 216 branch checks. No masks or compiled identity claim.

## Reproduce

Repository root, Python 3.12.3 and Capstone 5.0.7.

```sh
set -eo pipefail
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-return-callers
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
```

## Limits

Interpret argument setup and prologue separately, passing saved
registers, output and return PC to rpc-return-clock. Resume its
post-frame replay with all prior assumptions. Replay the second
parent flag address setup separately at 0x5a859ea. Model 0x5a45c10
as returning with volatile clobbers. No inference about other
entry paths, indirect callers, marker semantics, drop internals,
live interoperability, registration or full gates. Next resolve
the formatter slot 0x64e6e88 used with the second forwarded record.

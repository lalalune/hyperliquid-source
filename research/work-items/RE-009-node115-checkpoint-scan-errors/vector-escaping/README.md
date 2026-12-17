# RE-009 #3910 storage • escaping rejected checkpoint names

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d749a7372ec2b9b79e1612ec4778349f1eea39e8. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: ../integrated-vectors stopped at GOT slots 0x64dfa40 and
0x64df700. This replay resolves the compiler symbols at those edges in the
same discovery build. DebugList entry 0x167e150 references comma-space,
newline and comma-newline and the 48-byte pretty writer table 0x64078f8.
Its +24/+32/+40 methods match 0x1686bd0, 0x1686b70 and 0x168aa10.
The first two reference four spaces. The third references the same table
and dispatches to 0x1680500. Normal checkpoint diagnostics use compact
formatting. The pretty branch is a static alternative.

String Debug 0x1689750 calls 0x167d1f0. The latter indexes 0x46d6cc
for scalar values 0 through 39. Each of 40 compiler PC32 records yields
a signed difference from the table base using function VA + addend
minus field VA. Six distinct exceptions to 0x167d22b are NUL, tab,
LF, CR, double quote and apostrophe. The string mode leaves apostrophes
literal. Backslash compares separately at 0x167d21c. Both digit operands
point at the 16 lowercase hex digits (compiler symbol offset 176).
String slicing failures bind fmt/mod.rs 2942:38 and 2951:26 and the
0x16806c0 stub. The verifier checks the stub's next slot and both Unicode
helper destinations. It does not compare those downstream bodies.

Test results: two builds agree across seven complete FDEs. 2469/2545
raw bytes equal, all 2469 outside 19 PC32, PLT32 or GOTPCREL fields
equal. Placing those fields at the listed addresses gives 2545/2545
and the separately placed jump table matches 160/160. Per build, 2705
single-bit changes and eight truncations fail. Six synthetic directory
names exercise escaping in both diagnostic lists, canonical duplicates,
suppressed lookup errors, marker creation, hits and adjacent misses.
Only the rebuilt fixture runs. NUL is static only.

Runtime logs: offline.log records tool versions, escaped messages, target
data, jump cases and raw results. records.json indexes unmodified compiler.hex
by decoded byte offsets with target bytes, labels, hashes and operands.
All seven rust-core windows already exist. No registration or gate requested.
No full scan, unwinding, Unicode or linked ELF claim. Next trace the
limited display writer's cut through an escaped multi-byte path.

## Reproduce

From repository root with the sibling integrated-vectors prerequisites

```sh
h=research/work-items/RE-009-node115-checkpoint-scan-errors/vector-escaping
w=$(mktemp -d work/escaping.XXXXXXXX)
bash "$h/run.sh" "$w" > "$w/log"
cmp "$w/log" "$h/offline.log"
(cd "$h" && sha256sum -c MANIFEST.sha256)
```

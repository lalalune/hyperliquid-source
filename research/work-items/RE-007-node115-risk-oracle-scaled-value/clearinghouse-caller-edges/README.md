# RE-007 #3916 · Clearinghouse call graph and context variants

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base df6fa75b3d17e1c8bd22a703b40dbfa122f9f3c9. Static observation.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, no optimization.
The RE-001 Target reader checks the digest and uses ELF FDE extents.

    set -e
    u=research/work-items/RE-007-node115-risk-oracle-scaled-value/clearinghouse-caller-edges
    python3 -B "$u/edges.py" >work/edges3916.log
    cmp work/edges3916.log "$u/offline.txt"
    (cd "$u" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Test results: Two identical offline replays, 11 complete pairs, 24
shifted destinations rejected. No captured code executed.

Proof of change: clearinghouse-paired-inserts established three +0x51a
sites. Compare 0x2bf9e20 and 0x54de500 individually against 0x54dda00
(2801 bytes each, ELF VA). Only the middle-address variant tests
[rsi+0x1340] and loads [rsi+0x1338] instead of +0x7d0 and +0x7c8.
At +0x2ea all pass the loaded word in rcx to GOT 0x64e69b8
(0x421a8b0). Tag 0x1a2 at +0x2f5 permits the +0x300 load of the
insert key. The optional second input uses slot 0x64e4e58.
The candidate index goes to 0x3c49e70 via 0x64e7a08 at +0x4d5.
Only AL zero reaches the tag-one insert. Nonzero takes +0x59e
(0x195), as does index list exhaustion. Missing name takes +0x58e
(0xfa). The +0x30f and +0x500 paths clear edx for the same insert.

Runtime logs: offline.txt includes FDE ranges, raw code, LSDAs, every
changed byte index, external reference maps and mutation sites.

## Implementation and comparison

First caller changes 15 relative calls to nine distinct functions.
Compare each of those nine complete pairs including cleanup helpers.
Use fixed bindings from exploratory disassembly, retain common targets,
recalculate RIP displacements and external rel32 fields at the peer VA.
Apply the two context offsets only to callers. No residual mask.
Compare identical LSDA headers and call-site data, through the type
table base for ff9b. Absent LSDA must agree. Perturb each nonidentity
binding by one and check every corresponding peer instruction.

## Results and limitations

10,082 raw equal positions become 10,546/10,546 across pairs. This
counts the common destination twice. Target-to-target only, no new Rust
coverage, registration or gate. The second-level bindings remain
conditional, with data contents, register calls, CFI and whole ELF open.
Next independently place the Rust name lookup supplying the key.

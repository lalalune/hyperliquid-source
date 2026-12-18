# RE-001 · Five agent maintenance passes in one ELF (#3914)

Component l1-shared, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 45cc624e0b with the lane’s named filter. Do the calls from the maintenance and expiry routines
reproduce both the map rebuild and the specialized retain loop in one build?

## Evidence

These are ELF virtual addresses. Each wrapper and loop has an exact
.eh_frame FDE in the capture and a complete STT_FUNC and FDE in the probe.
The first column is the address of the caller's E8 instruction. The lengths
exclude subsequent int3 alignment. The short wrapper calls its loop at +0x15,
the other four at +0x20. The comparison counts exclude only linked
four-byte relocation fields.

| Call | Inferred pass | Wrapper [start,end) | Raw | Outside fields | Loop | Raw | Outside fields |
|---|---|---|---:|---:|---|---:|---:|
| 0x3be86a7 | Pending deadlines | 0x3ed2e10..0x3ed30f9 | 665/745 | 665/665 | 0x3d96e50 | 990/1040 | 988/988 |
| 0x3be8064 | Named agents | 0x3ed3100..0x3ed33e9 | 671/745 | 665/665 | 0x3d97260 | 341/366 | 338/338 |
| 0x3be8475 | Nonce floor | 0x3ed33f0..0x3ed36c9 | 655/729 | 649/649 | 0x3d97890 | 494/502 | 494/494 |
| 0x3be8018 | Primary agent | 0x3ed36d0..0x3ed39b9 | 665/745 | 665/665 | 0x3d97a90 | 1235/1265 | 1233/1233 |
| 0x3be80d0 | Reverse links | 0x3ed39c0..0x3ed3ca9 | 666/745 | 665/665 | 0x3d973d0 | 616/631 | 615/615 |

The five wrappers account for 3,709 bytes and 3,309/3,309 outside fields.
All five wrappers retain their [existing registrations](../RE-002-node115-vendored-p16-indexmap-retain/)
from 66d2907219, which landed while the comparison was underway.
This packet adds no registry entries. It checks all ten linked functions together.
All five loops are already registered. Their combined 3,668/3,668
non-field bytes provide a check on which instance each wrapper calls.
The comparison rejects duplicate compiled addresses, checks the original
caller instructions and selects each wrapper by its edge to the corresponding
loop. No instance is inferred from adjacency alone.

## Reproduce

Run in the repository root on Linux x86-64 with rustc 1.95.0
(59807616e), Python 3.12, pyelftools 0.33 and GNU binutils 2.42.

```sh
D=research/work-items/RE-001-agent-retain-family
tmp=$(bash "$D/build.sh")
python3 -B "$D/census.py" "$tmp" >"$tmp/replay.log"
cmp "$D/offline.log" "$tmp/replay.log"
(cd "$D" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3be7fc0 --stop-address=0x3be8984 artifacts/node/115/hl-node | grep 'call .*3ed[23]'
objdump -d -Mintel --start-address=0x3ed2e10 --stop-address=0x3ed3ca9 artifacts/node/115/hl-node
readelf -Wr "$tmp/first/release/pending_prune"
```

Use `--write` on census.py to regenerate census.json and bodies.bin.
build.sh uses two empty target directories with the locked offline manifest
from [pending prune](../RE-001-node115-l1shared-low-pending-prune/probe/).
Rust 2021, ThinLTO, opt-level 3, overflow checks, 16 binary codegen
units, --emit-relocs, indexmap 2.7.1, hashbrown 0.15.2, chrono 0.4.38,
tikv-jemallocator 0.6.0. Both linked .text hashes and comparison records
agree. No target or probe executable runs.

## Interpretation and controls

The prior wrapper probe used IndexMap 2.10.0 and hashbrown 0.15.4.
cross_check verifies its five stored body digests, field offsets, kinds and
target destinations against the new build. All 3,309 non-field positions
agree across the two builds. These five functions alone cannot distinguish
those versions. The #115 panic paths in these functions explicitly contain
hashbrown-0.15.2 and omit a version for indexmap.

The MIT probe combines the linked [named filter](../RE-001-agent-filter-3da7d60/),
[primary](../RE-001-node115-l1shared-low-main-prune/),
[nonce](../RE-001-node115-l1shared-low-nonce-sweep/),
[links](../RE-010-node115-agent-link-collect/) and pending reconstructions.
The pending comparison extracts equal deadlines. Primary and named expiry
keep equal timestamps. Nonce trimming stops at the first retained front.
The link predicate emits pairs and keeps every row. The five sibling
library predicates are compilation controls that share the bucket rebuild
across a crate boundary. Source grouping and type names remain inferred.

In isolation the original pending probe gave a 745-byte wrapper with
49 differences outside its fields. It called reserve_rehash directly
through PLT32 at field +0x1b7. Adding a library reserve caller left that
result unchanged. A library retain caller instead causes the compiled
code to load the function pointer through the GOT and call r13, as in
the node. The other four library predicates apply the same experiment
to the four remaining map types. A non-inlined index_of in the combined
probe introduced a five-byte forwarding function in the links pass.
Inlining that wrapper gives the same direct lookup at 0x4716520 from
both primary and links.

Each wrapper has one PLT32 loop edge, ten GOTPCREL references including
memset, rehash and panic paths, and nine PC32 loads of the assertion
message and eight Locations. census.json retains each addend, offset,
opcode destination, raw difference position and both frame records.
The comparison resolves PC32 through symbol plus addend plus four,
checks the 69-byte assertion, validates path suffixes and line/column,
and binds memset via GLOB_DAT. Panic and reserve pointers use RELATIVE.
The reserve load is at displacement +0xb7, +0xbb for links and +0xac for
nonces. The call is at +0x1b7 or +0x1a7 for nonces. CIE bytes and FDE
range and instructions match for the wrappers after excluding the first
12 FDE bytes (length, CIE offset and PC). None has an LSDA. The pending,
named and primary loops have equal LSDA call-site bytes. The other two
have no LSDA. Wrapper controls reject 7,418 single-byte changes across
both inputs, 100 wrong relocation kinds and 20 shorter or longer bodies.

## Remaining limits

The five wrappers reach the same target rehash slot 0x64ea660. All
corresponding compiled slots resolve to one helper. Its 1,087 bytes
differ in extent from the 1,084 at 0x3edbd80. Compare the placement of
the hashbrown panic and cleanup paths there next. Panic path prefixes,
vtable and data layout, transitive helper identity, personality placement,
the two parent routines and complete component ownership remain open.
No gate change or whole-ELF claim.

## Replay blockers on 74f63b68dc

The legacy links replay stopped at `unknown linked layout` after its
four edge checks. Two independent locked release links of the original
agent_links_probe had identical .text digest
`0a6dea11458736b7215129e7dca63eb00e71186261cc8c26c970154c44b6c540`.
[link.log](link.log) records the additional 631-byte placement at
0x1c3e0 and all seven differences against the historical archive. Offsets
116, 211, 387 and 590 contain displacements 0x2ea8, 0x48401, 0x48351,
0x51ee. The middle two reference the same memcmp import. The direct
targets at 0x1f300 and 0x21820 retain the earlier opaque classification.
Main's e971c95857 checks the fresh ELF relocations and both helper bodies.
This comparison needs no extra digest exception. The archived body and report
are unchanged. Reproduce the static comparison from the checkout root
with `python3 -B "$D/check_link.py"`. Linked layout may vary by checkout.

The expiry packet still pinned the unwind reader from 327b4d34de
after main extended it in 6e5eae1e71. This blocked make verify. Run
`python3 -B "$D/check_expiry.py"` with that history available.
[expiry.log](expiry.log) compares the reader at the previous SHA-256
7596312b98318c050ffc8365ff8b9bca2db7eecb04ad525bc55d4cc05a92d606
and the current one on two identical fresh builds. All four comparisons
agree, including the eight register mismatches at 0x3be8660, three LSDA
differences and 170 rejected mutations. Only the imported reader pin
changes in the expiry packet. Its exact archived replay still reports
record drift on this checkout. The linked probe start, text digest and
eight compiled bytes differ from the archived layout with either reader.
The target, unwind data and original negative result remain unchanged.

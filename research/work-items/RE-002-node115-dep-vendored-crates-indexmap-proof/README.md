# RE-002 #3929 · IndexMap occupied-entry subtraction on node #115

Foundation / vendored-crates, Linux x86-64, ELF virtual addresses.
Target `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis checkout `eaaf1086bdb50388144b27258334bf68aa187587`.
Question: what does the caller at 0x433d850 do on an occupied entry,
and can a single public build account for its helper choices?

## Observations

The verifier reads PC-relative .eh_frame FDE starts and ranges directly,
using work/index/node-115-fde.tsv as the discovery index. Capstone decodes
the three enclosing ranges and the full 217-byte [0x433d850,0x433d929)
routine. Calls at 0x2c41bd3, 0x55945ba and 0x559d96a use GOT 0x64e7bf8,
whose R_X86_64_RELATIVE addend is 0x433d850. These are positive xrefs,
without a claim of exhaustive incoming control flow.

RDI supplies the map, RSI addresses 16+4 copied bytes, RDX is saved in
RBX. The routine passes words at +56/+64 to 0x4717440 and the table
at +24 to 0x3ee63c0. A null return skips the update. Otherwise the
word at result-8 is checked unsigned against length at map+16. Failure
uses 0x6486c48 (src/map/core/entry.rs 186:22) and GOT 0x64df620.
The selected word at *(map+8) + 40*index + 8 is reduced by RBX.
At 0x433d8e8 borrow jumps to the epilogue. Nonzero without borrow
jumps to the store path. Equality falls through to 0x4718410, including
when both words are zero. The verifier rejects a real JB to JBE mutation
in a copy of the caller after digest validation.

## Reconstruction and limits

probe.rs models this as checked subtraction of a u64 for a 20-byte key,
with swap removal on exact exhaustion. No domain name or original type
is established. The Rust test covers absence, excess, zero, maximum,
positive remainder, exact subtraction and last-element replacement.
Only the independent test executable runs. No target execution.

The two original RE-002 packets node115-vendor-inventory and
build-provenance give no version in the directory name. The ELF confirms
all three paths starting with the vendor marker at file offset 0x4336d0,
52 relative descriptors at 14 coordinates, and no z_forks/indexmap/
marker. RE-002-node115-indexmap-release-sites selected 2.10.0 among
33 releases (upstream revision 91dbcc55d2b6be52b7f99929aebb7204a6576189).
This replay adds compiler evidence to that lead. The ELF .comment reports
rustc 1.95.0 and LLD 22.1.2. The candidate uses unmodified MIT/Apache-2.0
public archives with SHA-256 pins in replay.sh, std for indexmap and
no optional hashbrown features. The hashbrown-0.15.2 path also appears
in the helper descriptors. The equivalent pin, layout mix, optimization
and ThinLTO settings are experiments. Private edits, actual Cargo.lock,
feature unification and exact build flags remain unknown.

Starting from the compiler's reduce relocations, follow exact symbol
names to these full sections, including the nested removal edge.

| Target | Compiler method | Raw equal | 4-byte fields |
| --- | --- | ---: | ---: |
| 0x4717440 | IndexMap::hash | 359/363 | 1 |
| 0x3ee63c0 | RawTable::find | 268/300 | 8 |
| 0x4718410 | OccupiedEntry::swap_remove_entry | 207/235 | 7 |
| 0x3ec9410 | RefMut::swap_remove_finish | 340/380 | 10 |

All 104 differing bytes coincide with the 26 ELF PC32, PLT32 or
GOTPCREL fields with addend -4. No other masks. offline.log gives
offset, type number and observed destination per field. These destinations
are decoded from the target, not independent link predictions. Panic,
literal, hash writer and data closure remain open. The two Wave 21
removal labels cite 2.7.1. The same non-relocation bytes from 2.10.0
show why these bodies alone cannot distinguish the releases. All four
helpers already have catalogue rows. No new registerable window or gate.

The caller has the same five branch kinds and corresponding outcomes
but compiles to 224 vs 217 bytes. The probe reserves 0x68 vs 0x58
stack bytes and stores an extra zero discriminant. The separate lookup
experiment at 0x4716730 remains unmatched (159 vs 188), consistent with
the Wave 21 inlining obstacle. Next isolate the occupied-entry temporary
lifetime across codegen units. No caller byte equivalence is claimed.

## Replay from repository root

Populate work/ once from pinned public inputs if absent. The script
checks the hashes before extraction. All builds are serial with rustc.
Python requires Capstone 5.0.7 and pyelftools 0.32.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-indexmap-proof
curl -fsSL https://static.crates.io/crates/indexmap/indexmap-2.10.0.crate -o work/im.crate
curl -fsSL https://static.crates.io/crates/hashbrown/hashbrown-0.15.2.crate -o work/hb.crate
curl -fsSL https://static.crates.io/crates/equivalent/equivalent-1.0.1.crate -o work/eq.crate
make doctor
make verify
bash "$p/replay.sh" >work/check2
cmp "$p/offline.log" work/check2
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two fresh builds produced identical offline.log output. The helper
hashes cover unlinked compiler sections. The caller hex records preserve
both inputs to the control-flow comparison.

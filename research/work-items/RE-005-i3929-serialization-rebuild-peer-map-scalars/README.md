# RE-005 #3929: peer-map real scalar integration and snapshot recovery

Component: serialization (`bincode_fork/*`), worker 4. Target: Linux x86-64
hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `b659f4b9e` (coordinator/w10). Static target inspection only. New work is
MIT; the writer/map model reuses independently authored repository MIT code.
No gate, registry, production crate, or previous packet is edited.

## Gap and snapshot drift

The coordinator snapshot lacks previous commit
`b7b787cece456299a4f4d721b78ea9c7b31b1391`'s peer-map packet. Its original files
are preserved **byte for byte** under `former/`, including the former manifest
and raw positive/negative evidence. The replay executes that unchanged script
with its repository root and packet directory supplied explicitly; it does not
rewrite its source or results. The former 886-byte caller comparison still
passes on this snapshot. This is restored evidence, **not a new discovery or
additional matched window**.

The new bounded recovery removes `Word`'s deliberate `black_box(1)` scalar
stand-in. `probe.rs` now encodes the actual u32 using the established 1/3/5-byte
branches, calls the real u64/usize encoder, and can execute the complete map
wire path. Arbitrary-input wrappers retain scalar inputs against constant
specialization. They are build context, not recovered application functions.
No assembly, target-byte transplantation, or unlicensed inferred source is used.

Existing peer-row/tree packets, scalar-writer and upper-codec packets, component
paths, byte-window and seed catalogues were inspected. The missing result is
**composition of this map with working primitives**, not discovery of varint
thresholds or another claim on already known scalar bodies.

## Original observations versus inference

All addresses are original ELF VAs. Complete map FDE:
`0x5200490..0x5200806` (886 bytes). Former observations retain its file offset,
CFG, incoming call `0x5aaa87a` inside FDE `0x5aaa810..0x5aaab63`, six calls,
callee FDE digests, constant, location and GOT relocation analysis. Replay
rechecks all those records against the authenticated ELF.

Established field order is map count, then each ordered key's u32 zero tag,
four address bytes, boolean byte, and u64 value. The vector lives at encoder
+16. Return discriminant 8 continues; an error stops later fields. The map
uses the B-tree traversal and growth paths already described in the former
packet. `Ip`, `Info`, `Word`, and field names are inferred labels. This packet
does not assert a complete application schema or native type ownership.

## Compiler comparison and negative results

The former opaque-call model remains 886 bytes with 854/854 bytes equal outside
eight separately resolved operands. Its 862 corruption controls and former
902-byte negative candidate remain independently replayed, without new credit.

The **real-codec** model produces a complete **868-byte** map section versus
886 target bytes, reproducibly across two fresh builds. All eight source RELA
records, complete compiler bytes/disassembly, target calls and both hashes are
in `integrated-comparison.json`, `integrated.hex`, and `integrated.asm`.
No padding, truncation, operand placement, aligned-byte denominator or linked
identity is claimed for this unequal-extent candidate. Local branches are
checked against decoded instruction boundaries.

`scalar-comparisons.json` preserves complete compiler bodies/relocations for
Word (367 bytes versus target 422 at `0x5821f30..0x58220d6`) and usize (568
versus target 640 at `0x5822910..0x5822b90`). These are explicit **negative body
comparisons**. The compiler's knowledge of real helper bodies changes codegen;
this is not evidence that the target omits the source checks or uses these
exact source types. The initial real-codec candidate without arbitrary-input
wrappers had 868 bytes and seven relocations; the retained model has eight.

## Replay and offline controls

From repository root, with no arguments and no networking:

```sh
python3 -B research/work-items/RE-005-i3929-serialization-rebuild-peer-map-scalars/replay.py
```

Requires installed rustc 1.95.0, Python, Capstone, pyelftools and GNU binutils.
Compiler options: edition 2021, opt-level 3, overflow-checks=yes, v0 symbols,
ThinLTO, seven codegen units; builds are serial. Only independently compiled
Rust checks execute. Captured node/visor code is never run or emulated.
`--record` explicitly regenerates new results, never the former records.

`codec_checks.rs` checks 206 fixtures in both debug and optimized builds:

- Explicit golden encodings at 0, 1, 250, 251, 252, 65535, 65536, u32::MAX,
  2^32, and u64::MAX, preserving a nonempty prefix at twelve capacities.
- A fallible generic writer refuses the first/second/third write. Checks cover
  exact call count and the marker retained before payload refusal. These are
  authored writer-interface controls, not simulated native OOM execution.
- Complete maps of 0, 1, 2, 250, 251, 252, 65535 and 65536 entries, inserted in
  reverse order, at seven initial capacities. Every output byte is compared
  against explicit golden scalars and ascending four-byte keys; sizing must
  equal actual output length. Both boolean values and all scalar widths occur.
- Four compiled mutations (wrong scalar marker, key tag, omitted flag, wrong
  map count) must fail the same fixtures. Former append controls also replay.

## Results and limitations

`offline.log` retains actual replay output. `verification.log` records baseline
and final repository verification and reproduction outcomes. Baseline
`make doctor verify` reaches `verify_packets` but fails on the pre-existing
`src/clearinghouse/src/margin_tiers.rs` packet digest mismatch. That unrelated
file is untouched; this is not a successful repository verification claim.
Full suite/catalogue remain coordinator-owned.

Working map/scalar composition is now testable, while target byte identity
remains open. Native allocator/helper bodies, error enum ownership, full
schema, final link placement, unwind/LSDA identity and whole-node equivalence
remain gaps. Next: qualify the real scalar compiler bodies and cross-crate ABI
without opaque stand-ins, then repeat the complete map comparison.

# RE-007 #3916 · Independent placement evidence for the flat margin selector

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base 7f21f18d2f99514a8d8d5c84635931ecb883bada. MIT. Static offline only.
Boat automatic sync reported missing Git ancestor 4a0ae78878776c0e0cba2945bd3fdebedb1eb787.
The compose, range and row sources, selector packet, margin_tiers.rs and fp-risk.json
had no diff against local origin/main 668936e31c520e6c4940a0b963c5bbdc6ecee29a.

## Question and scope

Can compiler symbols and disjoint instructions predict the seven fields of
node115-risk-tier-bounds-3cd80d0? RE-007-risk-tier-selector previously used
the observed destinations. RE-007-i3916-risk-rebuild-margin-operands covers
the two arithmetic callers. The new verifier, offline log, this note and
manifest are the entire change. No registry, source or gate change.

In node115-margin-flat-compose, src/lib.rs uses node115-margin-range Ring::through
and the row-adapter path to node115-margin-row/lib.rs for selected arithmetic.
tests/compose.rs exercises wrap duplicates, invalid views, arithmetic boundaries
and small rings. Its checked API stops at diagnostics. The compiler candidate
here is the existing hinted range.rs with clearinghouse margin_tiers.rs.
It models the common native selection step and is compiled separately from
the checked API. The empty seed list supplies no boundaries. From indexed
FDE locations we check actual CIE encodings, PC-relative starts and extents,
decode both callers from entry and verify calls at 0x38b532d and 0x38b54dd.
All jumps in the 135-instruction selector land at decoded instruction starts.

## Observations

The registered 0x3cd80d0..0x3cd8292 body has 426/450 raw equal bytes,
422/422 outside seven RELA fields. Both registered hashes are checked.
For each field the verifier compares S + A - P (slot address for GOTPCREL)
with the signed target word after independently choosing destinations.
It never writes operands into code. The log retains compiler hex, actual
RELA, selected disassembly and per-field predictions in ELF coordinates.

* Searching .text at indexed FDE starts gives one matching 1,429-byte tree
  body at 0x35c14a0 after excluding its 18 internal four-byte relocations,
  and one exact 228-byte inclusive partition at 0x4550ee0. Those symbols
  predict offsets 151, 181 and 281, gaining ten raw bytes.
* The object Location has an absolute path relocation. We remap the installed
  Rust source root to /rustc/ plus the compiler commit at compile time.
  Without remapping the local path length was 113 versus 79. Fourteen target
  RELATIVE records agree on full path, length and slice/index.rs 1020:51.
  Disjoint LEAs at 0x3be71d1, 0x452c4d5 and 0x4534d11 all load 0x6484f70
  into RCX before clearing EDI and calling via 0x64df570. The slot resolves
  to the 200-byte FDE at 0x16817e0. Reusing this peer pair for offsets 435
  and 446 gains eight bytes. This supports a shared panic path without
  proving panic internals or uniqueness of the linker pool.
* Thus five fields predict **444/450** including the unchanged coincident
  zero bytes. Two strict partition symbols each match three exact 226-byte
  bodies. Calls at 0x2dd1c38 and 0x4de5b8d use 0x24c4720 and 0x57f2d30.
  The remaining 0x45510d0 is also closest to the unique inclusive helper
  (496 bytes apart). Choosing that copy for both offsets 235 and 259
  predicts **450/450**. This last step is a layout inference because other
  callers could share a copy. Six differing bytes remain without it.

For coordinator review, retain the existing window and consider the five
supported fields as placement evidence. No new function coverage, original
build identity, full tree linkage, unwind equivalence or risk policy claim.

## Replay

From repository root with work/index/node-115-fde.tsv available, run

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-part-risk-07-proof
python3 "$p/verify.py" >work/r07-replay.log
cmp "$p/offline.log" work/r07-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The log records commands with temporary and sysroot paths abbreviated.
Four offline locked Cargo tests and six hinted selector tests run on
Rust 1.95.0. Only independently built Rust runs. After digest validation
the comparison rejects flipping the low bit at each of 450 offsets in
private copies, both alternative strict placements and 13 alternative
Location predictions. No digest shortcut is used for these controls.

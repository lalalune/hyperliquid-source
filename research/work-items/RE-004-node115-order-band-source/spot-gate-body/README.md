# RE-004 #3908 · Complete spot admission caller

Assets, Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 4ad6e664595f633cd3c8cfb6e8591b115aa6a857. Independent Rust, static
comparison and synthetic tests only.

## Reproduce

From repository root, Linux x86-64, Rust 1.95.0, Python 3.12.3 and Capstone
5.0.7. check.sh records flags, input hashes and two object builds. Standalone
rustc uses std and the existing MIT fresh_hash source, no Cargo graph changes.

```sh
d=research/work-items/RE-004-node115-order-band-source/spot-gate-body
bash "$d/check.sh" >work/i3908/replay.log
cmp "$d/result.log" work/i3908/replay.log
sha256sum -c "$d/MANIFEST.sha256"
```

## Evidence

The parent records.json disassembles [0x3c0f840,0x3c0fb01) ELF VA. The
spot-row-probes and spot-seeded-lookups siblings identify both map cores
and direct callees. Slot 0x64e6a90 is used at 0x28956bd, 0x517b66d and
0x517c75d (RE-004-order-band-gates-115/callers.tsv). body.py verifies
the complete FDE against the compiler function symbol and section.
result.log retains both byte strings and every differing byte index.

## Implementation and comparison

Previously only a logical projection existed here. The standalone
src/node115-spot-price-band/spot_gate.rs uses std BTreeSet descent at
+0x210, the token stride 32, both seeded lookups and the multi-entry
asset pointer test at 0x3c0fa9f. A shared exclusion exit, separate output
stores and PIE direct calls reproduce branch layout. An exploratory
737-byte status-expression build differed in extent and is excluded.
The two final objects agree. One 705-byte function, 649 raw equal,
zero differences outside 15 four-byte RELA fields (PLT32 calls, PC32
constants and panic records, GOTPCREL panic calls). All 645 unmasked
single-byte changes rejected. No raw identity claim at this stage.

The linked Rust tests use parent price vectors, RE-014 target-smoke hash
words and synthetic metadata including reversed seeds and exclusion
precedence. They check output address, inactive payload preservation,
active percent except NaN payload identity, and the token panic. No
captured execution. make doctor passed. Base make verify failed on
src/exchange/src/perp_trade_limits.rs digest and make catalogue-check
on unpinned comparison evidence at tools/byte_progress.py:390.

## Remaining scope

Valid live arrays and finite probe chains required. Opaque gaps and unused
argument have no inferred meaning. No arbitrary snapshot safety, helper
identity, panic provenance, original compiler provenance or component gate.
Controller candidate for one additional normalized caller subject to
overlap review. Next resolve the 15 references and check linked bytes.

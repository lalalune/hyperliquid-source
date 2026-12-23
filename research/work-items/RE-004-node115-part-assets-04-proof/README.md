# RE-004 #3908 | Spot size diagnostic placement and unwind on #115

Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base 2c805381113feb492106d1a1f7125d14f4204835. MIT analysis.
Only this packet changes. It adds an offline verifier, captured output, test
results and their manifest. No change to Rust, ownership, gates or tooling.

## Evidence

The two assets rows node115-fp-w7-assets-29aea00 and
node115-fp-w7-assets-593da30 already cover the complete bodies. The seed
catalogue is empty. The FDE index entries 34203 and 114510 guided selection.
The new question is whether independent bindings predict all the excluded
fields and whether the same build predicts the two unwind records.

| Caller site | Body, exclusive end | ET_REL raw | Fields checked | Placed comparison | .eh_frame |
| --- | --- | ---: | ---: | ---: | --- |
| 0x22e50f2 | 0x29aea00..0x29aeaf2 | 226/242 | 4 | 242/242 | 0xd752dc 36/36 |
| 0x517b04f | 0x593da30..0x593db22 | 230/242 | 4 | 242/242 | 0xfb7940 36/36 |

Each caller loads a stack word and compares it with 0x1a2 after CALL.
Both 73-instruction bodies branch to +220 on first-index failure and +207
on second-index failure. Internal jumps land on decoded starts. Both DIV
widths and both RETs appear in offline.log. These are static observations.
The split between unwrap and bounds panic follows from the object symbols,
argument setup, source locations and helper literals.

The verifier builds the existing MIT [Stream E1 probe](../RE-004-node115-stream-e1-orderbook-assets-logic-byte-matches/main.rs)
with rustc 1.95.0 ThinLTO, one codegen unit, checked overflow and saved
objects. Its std-only size function uses indexed pair access and a token
Option unwrap. No jemallocator sibling is needed. The log retains the
full object body, relocation offsets, kinds, symbols and addends.

* The disjoint registered quote lookup at 0x3c47ae0 supplies two LEA/CALL
  pairs. Four R_X86_64_RELATIVE entries bind their data and GOT slots.
  The path is l1/src/spot_meta.rs. The unwrap at probe 246:9 maps by role
  to 119:33 and the index at 255:31 to 590:25. These are explicit source
  site correspondences. The probe's own file/line records differ.
* The helper FDEs start at 0x1680c10 and 0x1680cbf. Their literal loads
  identify Option unwrap and bounds failure independently of the size
  bodies. For type 2 PC32 use the peer Location address. For type 9
  GOTPCREL use the peer slot. Compare destination + addend - field VA
  as signed little-endian i32. Four high bytes in the second body already
  agree with the unlinked object. All 32 bytes participate.
* Each caller supplies the code PC. The end of the preceding frame supplies
  the record VA. The object's 24-byte CIE matches the target CIE at
  0xca6ed8. Check the backwards CIE distance and PC32 initial location
  independently, then compare all other bytes including range and CFA
  instructions verbatim. No masks or rewritten machine code. One low-bit
  flip per byte in fresh comparison inputs rejects 484 text and 72 frame
  corruptions after authentication.

The assigned no_std lib.rs uses logical slices and preserves inactive output
bytes. Its input_only_driver.rs uses std and the existing fixture adapter.
Neither requires external crates. The verifier builds both independently
and compares 73 frozen [target observations](../RE-004-spot-decimal-115/target-smoke.tsv)
including two stops at each index boundary. The crate still stops before
diagnostics. Compiler identity here applies to the separate layout probe.
This predicts placement given peer bindings, without reconstructing linker
ordering, panic execution, original types, all callers or a whole ELF.
Coordinator candidates are placement upgrades for the two existing rows
and the two associated FDE comparisons. Zero additional text coverage.

## Replay from repository root

```sh
p=research/work-items/RE-004-node115-part-assets-04-proof
make doctor
make verify
cargo +1.95.0 test --manifest-path src/node115-spot-decimal/Cargo.toml --offline --locked --release -j2 --target-dir work/a04/cargo
python3 "$p/verify.py" > work/a04/replay.log
cmp "$p/offline.log" work/a04/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor passed. Repository verification independently exited 2 before
the new verifier was written and again after testing on the tested base.
verify_packets reported a digest mismatch for src/node115-agent-erase-state/nonce.rs.
On initial checkout f7af0efa5b the reported mismatch was
../../../tools/node115_lu_bintableinit_caller_6sites.py. Neither file
was changed. Run the isolated commands even if that check fails.
Two release tests passed (tests.log). Only reconstructed Rust ran.

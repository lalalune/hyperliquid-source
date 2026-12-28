# RE-001 #3906 and RE-002 #11364 · MessagePack row decoding

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

When does the decoder reserve storage, reject duplicates and drop a pending
key? This change adds row collection to the [base map](../../../src/node115-base/src/l1_map_read.rs)
and checks the full frames of two [earlier text readers](../RE-001-node115-alt-hinted-string-rows-5981140/).
The text probes and base implementation are separate builds.

## Key ownership on failure

| Caller | Visitor | Bytes | Key read fails | Value read fails | Growth fails | Drop vector |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| 0x4977610 | 0x5981140 | 814 | +795 | +755 | +753 | 0x594e000 |
| 0x48f4f00 | 0x5987bc0 | 838 | +817 | +775 | +773 | 0x5950540 |

The first column names the containing caller. Both call instructions are
at its start plus 0x135. Landing offsets are decimal, relative to the
visitor start. The key decoder call at +211 lies in [197,216). Its pad
directly drops the vector and resumes unwinding. The value call at +286
lies in [252,291). Its pad first tests rbp, the pending string capacity,
and conditionally calls the deallocator through 0x64df4a0. The growth
pad jumps to that same capacity test path. Both then drop the vector.
No key is freed twice. The Rust type names are inferred from matching
compiler probes, including the u64 and u32 value decoders respectively.

Each 32-byte text row has a 32,768-row reservation limit. The vault
visitor at 0x596c600 clamps to 0x38e3 rows and multiplies by 72 before
allocating. These cases support a 1 MiB initial bound. A short hint
allows growth. On end of input, the constructor may reject duplicates
and call the custom error builder using the 13 bytes at 0x9385ec.
Decoder errors bypass that constructor. The generic zero-size and
missing-hint cases are defensive extensions. The closure interface
lets both visitor forms supply rows without adding a Serde dependency.

## Evidence and limits

* [Records](records.json) preserve unplaced text bodies, all 34 operands,
  compiler names, frame sizes, complete comparison fields and a 16-unit
  control. [Replay](replay.py) checks target and raw digests, caller
  edges, operand positions, GOT slots, direct destinations, data and
  the resume import. Only the four-byte PC-relative fields are placed.
  Callee ownership and complete callee equivalence are separate.
* Rust 1.95.0 with eight codegen units reproduces both 84-byte object
  FDEs under the registry comparison, including CFA padding and LSDA.
  At 16 units the first CFA program has four extra zero bytes. Its
  instructions still match. Counts 1, 2 and 4 in the discovery build
  gave no pair matching outside relocations. Only the eight-unit pair
  is entered in [the ledger](results.tsv).
* [The adapter](read.rs) exercises the base implementation against
  synthetic MessagePack maps and pair sequences. The fresh object
  check compares all eight bodies and frames against the
  [previous direct and staged probes](../RE-002-i11364-unwind-sweep-foundation-map-visitors/records.json).
  Relocation symbol names can differ. The new constructor symbols are
  recorded separately. Staging uses identity adapters only in a temporary
  source copy. The maintained direct loop emits 1,278 vault bytes versus
  1,269 in #115. The other direct bodies differ at 21, 19 and 475
  non-relocation offsets. The staged probe reproduces the three earlier
  matches. Its vault body differs at +0xcb, +0xdd, +0x1c9 and +0x1db,
  exchanging stack offsets 21 and 22 for key bytes 4 and 6. No stack
  offsets are masked. There is no new full-function claim for these
  four visitors, their sequence counterparts or the linked node.

## Offline reproduction

Run from the repository root with the pinned artifact and Rust 1.95.0.
The build uses the existing locked dependencies. It runs only synthetic
Rust tests. The captured node and visor are never executed.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-row-decoding
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_row_decoding_115.py
cargo +1.95.0 test --locked --offline --manifest-path src/node115-base/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/node115-base/Cargo.toml --features tokio-supervision
```

See [offline output](offline.log) for source hashes and observed results.

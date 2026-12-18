# RE-009 #3923 · Compact ABCI digest tree JSON

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component abci. Base 42f46792e2d49e2dabc01c1bbab27d7f56f91bf9.
Does the compact exchange_abci_hash field in the checkpoint record write the
same recursive pairs as the independently reconstructed reduction tree?

## Observations

All addresses are ELF VAs. The calls at 0x2d4cb7c and 0x25f19fe lead through
0x25f19b0 to 0x28b5780. The latter loads its three field arguments at +8,
+16 and +0 and references the exact strings height, abci_digest and
exchange_abci_hash. The key bytes are checked against both ELFs. The [earlier
static analysis](../RE-017-node115-exchange-abci-hash-tree-json/README.md)
identified the following two functions. Here they are rebuilt together.

| Full FDE interval | .eh_frame VA | Raw equal | Equal outside RELA | Fields |
| --- | --- | --- | --- | --- |
| [0x25b0bb0,0x25b0d89) | 0xd28880 | 436/473 | 433/433 | 10 |
| [0x2579da0,0x257a23b) | 0xd22e28 | 1103/1179 | 1099/1099 | 20 |

At 0x25b0c3a the field writer dereferences its last argument. Tag 1
(0x25b0c5c) selects a tail jump at 0x25b0c79 to 0x2579da0 with the payload
at +8. The other branch uses 32 input bytes at +1, a 66-byte scratch
buffer and 0x26310e0. The sequence reads pointer and length at +8 and +16.
Empty sequences close immediately. The first and subsequent rows call
0x25fba40 for a 64-bit index and choose recursion (0x2579e6d, 0x257a011)
or a digest (0x2579ed2, 0x257a058). The row stride is 48. The nested
case retains order, duplicates and empty children. The probe uses an
untagged enum with a Vec of tuples. These Rust names and types are inferred.
Only valid Rust discriminants are modeled.

## Implementation and comparison

The independent MIT probe in layout.rs uses the existing RE-002 lock for
serde 1.0.229, serde_json 1.0.154, impl-serde 0.4.0 and itoa 1.0.11.
The harness supplies dependency rlibs. Its application code is not linked
into the probe. Each profile builds twice with matching functions, symbols,
relocations and frame payloads. The 16-unit build uses a compact Formatter
with an out-of-line decimal conversion. Quoted and Vec::reserve users
keep the string and growth paths shared. The single-unit library build
uses stock compact and pretty users to expose the itoa integer formatter.

[compiled.json](compiled.json) retains the compiler bytes and native hashes,
file offsets, frame records, relocations, ordered destination vectors,
same-length census and controls. [bodies.bin](bodies.bin) concatenates only
the first two original unplaced compiler bodies. Each function starts at
section offset zero and occupies the entire section. Only actual four-byte
PC32, PLT32 or GOTPCREL operands with addend -4 are excluded in the
relocation comparison. The separate placement check requires the whole
target after computing each displacement from its prescribed destination,
including the two calls back into the recursive function. The CFI check
compares from the FDE range through the end including padding, checks the
linked PC separately and requires empty augmentation. CIE identity is open.

Nine distinct FDEs total 4,173 B with 3,840 raw-equal bytes. Zero bodies
are raw-equal. All nine qualify outside 86 operands when the stock
decimal build is used. The other seven are context only. These include
0x28b5780, 0x25a0120, 0x2599420, 0x25bf330, 0x26310e0, 0x25fba40
and 0x231e050. The same symbol in the main probe maps to one destination.
The custom decimal wrapper differs at offsets 277 and 278 (unsigned
comparison against 21 versus 20 with a different branch). Its 292/294
result stays unmatched. The separate stock itoa function qualifies at
294/294. There is no single linked build claim.

All 37 field-sized and 16 sequence-sized FDEs were compared. The alternate
hits 0x506d4e0 and 0x5025a10 have different destinations. No credit for
either. The two selected windows are generic dependency instances allocated
to abci through this record. The 1,652 B carry the vendored-crates tag.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7
and rustc 1.95.0 (59807616e, LLVM 22.1.2), first populate the locked cache
if needed. The verifier records both rustc option sets and uses the exact
rlibs in work/pair17/release/deps. No captured executable is launched.

```sh
D=research/work-items/RE-009-node115-abci-tree-json
H=research/work-items/RE-002-node115-json-l1map-pair-seq/probe
cargo +1.95.0 fetch --locked --manifest-path "$H/Cargo.toml"
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/verify.py" --target artifacts/node/115/hl-node >work/replay17.log
cmp "$D/offline.log" work/replay17.log
cargo +1.95.0 test --manifest-path src/node115-abci/Cargo.toml --locked --offline --test checkpoint_execution --target-dir work/abci17 -j4
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Evidence and limits

[Offline output](offline.log) includes 96 rejected controls. Each initial
opcode and each displacement is individually corrupted. An equal-length
exchange_abci_hasx rename keeps the same machine instructions but fails
the key comparison. The Rust test mirrors checkpoint_execution's zero
height, maximum index, empty subtree and leaf and compares both formatters
before line framing. All 27 checkpoint_execution tests passed.

The verifier checks dynamic slots, the memcpy import, both escape tables,
the decimal digit table, panic text and Location crate/file suffixes and
line/column. Absolute build paths and Location pointers differ. External
error and allocation paths, to_hex_raw, full unwind and linked layout
remain open. No vtable dispatch was needed in the selected functions.
The comparison does not establish tree construction, runtime checkpoint
compatibility or complete component ownership. No gate change. Next try
retaining the stock itoa call in the same build as the recursive loop.

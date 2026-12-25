# RE-015 #3921: token-annotation collector and reader, all-DEX open-order collector

Component `info-api`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only; no captured program was run. Bounds are complete `.eh_frame` FDEs.

Question: do the three unregistered functions 0x2381930, 0x2cfa3f0 and 0x23477a0 match Rust rebuilds,
and are LLVM tuning options needed for that?

## Result

| Function | Bytes | Raw equal, unlinked | Relocations | After placement | LSDA |
|---|---:|---:|---:|---:|---:|
| 0x2381930..0x2381bd7 collect tokenConciseAnnotations rows | 679 | 633 | 12 | 679 | 32 B equal |
| 0x2cfa3f0..0x2cfa624 read tokenConciseAnnotations | 564 | 522 | 11 | 564 | 44 B equal |
| 0x23477a0..0x2347b95 collect all-DEX open orders | 1,013 | 914 | 27 | 1,013 | 104 B equal |

All three match. No LLVM option is used. Outside the relocation fields no byte differs. The unwind
programs and LSDAs are byte-equal. The CIEs are too, apart from the linked personality pointer, which
the objects bind to `DW.ref.rust_eh_personality`.

## Observations

- `verify.py` applies each compiler relocation with S + A - P. The destination comes from a table that
  names one node address or GOT slot per symbol, not from the operand being compared. The set of
  operands that leave each target function equals the set of relocations.
- Callers in `.text`: 0x2381930 only from 0x2cfa4e3 (in 0x2cfa3f0); 0x2cfa3f0 only from 0x2a5b352 and
  0x2a5b470 (both in 0x2a5b250, registered as info-api); 0x23477a0 only from 0x2b7c62a (in 0x2b7c4b0,
  registered as info-api). None of the three addresses is stored as a pointer.
- Several callees are compiled in the same builds. These equal the node body at the named destination
  outside their own fields: 0x294cb00, 0x231e050, 0x2311360, 0x22fe6d0 (collector build); 0x24d64b0,
  0x2ddd210, 0x2de1af0 (reader build); 0x229afe0, 0x28287a0, 0x230af10, 0x2308550, 0x23107f0 (orders
  build). In the reader build the stand-ins for 0x2381930, 0x231a970, 0x23b1980 and 0x26c82b0 differ from
  the node, and in the orders build the shared reserve function 0x231e050 differs. Those edges rest on
  the callee's role and its existing registry label. `records.json` lists every case.

Trials with rustc 1.95.0, whole-function comparison (`-` means no match):

| Function | Change | Bytes |
|---|---|---:|
| 0x2381930 | `Cursor::find_map` marked `inline(never)`, no LLVM option | 724, - |
| 0x2381930 | attribute removed, 7 or 16 units | 679, match |
| 0x2381930 | std's default `find_map` (no override) | 1,634 to 1,637, - |
| 0x2cfa3f0 | one unit | 558, -; final panic call missing |
| 0x2cfa3f0 | two units, with or without `-disable-branch-fold` | 564, match |
| 0x23477a0 | crate without the context functions, 2, 3, 8 or 16 units | 967, - |
| 0x23477a0 | context functions without the `spare_*` pair, 3 units | 1,002, -; two constant moves missing |
| 0x23477a0 | all context functions, 3 units | 1,013, match |
| 0x23477a0 | all context functions, 4 or 5 units | 967, - |

At 16 units the first match also gives the iterator 0x294cb00 at 351 of 351 bytes outside its fields.

## Inferences

- `-rotation-max-header-size=6` and `-unswitch-threshold=12` in RE-012-info-annotation-path-115 made up
  for the probe's own `inline(never)`. `-disable-branch-fold` in RE-012-info-token-annotations-115 was
  not needed. Neither says anything about the node's build flags.
- The 46-byte gap reported for 0x23477a0 in RE-012-info-open-orders-115 came from codegen-unit placement.
  The gap closes when `alloc::raw_vec` shares a unit with the collector while `IntoIter::drop` stays in
  another. The source of the query did not change.
- Owner info-api for all three follows from the sole-caller chains. 0x2381930 and 0x23477a0 are
  instances of `SpecFromIterNested::from_iter`, so the proposed rows carry the `rust-alloc` tag.

## Build devices

- `orders.rs` ends with 46 context functions that are not node code. They only give two codegen units
  their weight and keep the reserve arguments variable. The unit count 3 is chosen for the same reason.
- `reader.rs` keeps the sort, the tree build and the projection as stand-ins, and is built as an object
  with two units.

## Unknowns

- Original names, field names, crate boundaries and unit layout. Types are layout models.
- Meaning of the 16-byte index key and of the 24 skipped bytes in the stored annotation.
- Runtime behaviour is not tested, and the objects are not linked into a node.

## Files

`build.sh` compiles the probes; `verify.py` compares them and runs the controls; `records.json` holds
relocations, destinations, unwind and LSDA bytes; `bodies.bin` holds the unlinked bodies and `placed.bin`
the same bodies with relocations applied; `registry-rows.json` holds the proposed registry rows (not
registered by this packet); `offline.log` is the real output.

Controls, all refused for the expected reason: one flipped bit in the first byte of every instruction, every relocation removed
in turn, every destination moved by one, one extra byte, a flipped bit in every LSDA byte and in every unwind byte before the trailing padding, a
changed CIE and a missing LSDA.

## Reproduce

From the repository root, with the locked tikv-jemallocator 0.6.0 in the cargo cache. The allocator build
needs about 330 MB.

```sh
p=research/work-items/RE-015-i3921-annotation-and-order-collectors-115
(cd $p && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 build --release --offline --locked --target-dir work/ann/dep \
    --manifest-path research/work-items/RE-012-info-query-cleanup-115/Cargo.toml
bash $p/build.sh work/ann/b work/ann/dep/release/deps
python3 -B $p/verify.py work/ann/b   # fresh objects against the stored record and the node
python3 -B $p/verify.py              # stored bodies only
```

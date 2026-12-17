# RE-005: node #115 decoder of {usize, usize, newtype over [u8; 2048]}, raw-equal (1 FDE, 320 B)

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Component: `serialization` (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, `-Copt-level=3 -Coverflow-checks=yes
  -Csymbol-mangling-version=v0 -Crelocation-model=pie`, `--emit=obj`. No `-Z` or comparison flags.
- The bincode-fork harness is used in place from `RE-005-node115-serialization-addr20-u64-decode/harness`.

## Observations (offline.log)

- `0x5968840..0x5968980` is a complete FDE and the only one in the target equal to the compiled `record` outside its
  relocation fields. After placement all 320 bytes are equal.
- It decodes a `usize` (stored at +0x800), a second `usize` (+0x808), then 2048 bytes (+0).
- The three calls are placed at the nearest target copy of the callee: `0x5821340` twice (`usize` decode, copies
  `0x2cd7bb0` and `0x5821340`) and `0x58214b0` (the only FDE equal to the compiled `decode_u8_array::<2048>`).
- The `memcpy` load is placed at `0x64df508`, the one slot that a `R_X86_64_GLOB_DAT` relocation of the target binds to
  `memcpy`. The measured displacements are not used.
- Negative controls: without the newtype 272 B; with two newtype layers 377 B; with the two integers swapped 320 B with
  2 differing bytes. A corrupted body is rejected.

## Unknowns and limits

- Type and field names are unknown. The source shape is one that reproduces the bytes; `repr(C)` in the harness only fixes
  the observed layout.
- The candidate sibling `0x2cd9710` (308 B), where the array read is inlined, does not match yet (scratch result, not in
  offline.log).

## Reproduce

```sh
python3 -B research/work-items/RE-005-node115-serialization-u8x2048-usize-pair-decode/rebuild.py --check
python3 -B research/work-items/RE-005-node115-serialization-u8x2048-usize-pair-decode/rebuild.py --rebuild
python3 -B research/work-items/RE-005-node115-serialization-u8x2048-usize-pair-decode/rebuild.py --negatives
python3 -B -m unittest -v tests.test_serialization_u8x2048_usize_pair_decode_115
```

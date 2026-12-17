# RE-005-i3907-serialization-size-encoders-wave1

Clean-room, `#![forbid(unsafe_code)]`, zero-external-dependency Rust `1.95.0`
reconstruction of **7 unclaimed first-party `serialization` (`bincode_fork`)
`SizeWriter` encoder FDEs (`+2,004` `.text` bytes)** for Linux x86-64 **Node #115**
(`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Key Findings

- Defining primitive `bincode_fork::Encode` impls (`u8`, `usize`, `ByteArr<N>`)
  without `#[inline]` inside the `bincode_fork` rlib crate prevents MIR constant
  folding of `bytes.len()`, causing LLVM ThinLTO (`opt-level=3`,
  `overflow-checks=true`, `lto=thin`, `codegen-units=1`) to lower
  `SizeWriter::write`'s checked addition to node #115's exact
  `cmp $-N, %rax; jae` sequence.
- Evaluating `self.len()` before borrowing `encoder.writer()` reproduces
  node #115's exact register allocation for slice/vector length-prefix encoding.
- Two-variant enums wrapping a 32-byte `Vec<u8>`-leading struct alongside a
  24-byte variant reproduce node #115's `0x8000_0000_0000_0000` `Vec` capacity
  niche (`cmp (%rsi), %rax; jno` / `movabs $0x8000000000000000`).

## Reconstructed FDEs (7 / 7 = 0 non-reloc diffs)

| Node #115 Range | Size | Relocs Placed (Zero-Peeking) | Raw-Equal Bytes | Semantics |
| --- | ---: | ---: | ---: | --- |
| `0x2702730..0x27027fd` | 205 B | 1 / 6 | 185 / 205 B | `<TwoNiches32 as Encode>::encode::<SizeWriter>` |
| `0x4fb6130..0x4fb6225` | 245 B | **4 / 4** | **245 / 245 B (100%)** | `<[Elem432] as Encode>::encode::<SizeWriter>` |
| `0x5b56f70..0x5b5708a` | 282 B | 4 / 5 | 278 / 282 B | `<Vec<Elem40> as Encode>::encode::<SizeWriter>` |
| `0x4fb64c0..0x4fb65e1` | 289 B | 5 / 6 | 285 / 289 B | `<(&MainObj, &SecondObj) as Encode>::encode::<SizeWriter>` |
| `0x5b56ac0..0x5b56be1` | 289 B | **5 / 5** | **289 / 289 B (100%)** | `<Vec<Elem64> as Encode>::encode::<SizeWriter>` |
| `0x232d750..0x232d8ab` | 347 B | 4 / 5 | 343 / 347 B | `<Vec<WireSig> as Encode>::encode::<SizeWriter>` (CGU 1) |
| `0x5b57090..0x5b571eb` | 347 B | 4 / 5 | 343 / 347 B | `<Vec<WireSig> as Encode>::encode::<SizeWriter>` (CGU 2) |
| **Total** | **2,004 B** | **27 / 36** | **1,970 / 2,004 B (98.30%)** | **2 / 7 100% raw-equal (534 B)** |

## Reproduction

```bash
python3 -O -B research/work-items/RE-005-i3907-serialization-size-encoders-wave1/rebuild.py --double-build --self-test
python3 -O -B -m unittest -v tests/test_serialization_i3907_size_encoders_wave1_115.py
```

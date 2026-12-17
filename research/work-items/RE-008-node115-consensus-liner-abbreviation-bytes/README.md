# RE-008 · Compiled-byte comparison of the #115 consensus liner abbreviation

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `consensus`, lane approach B (register consensus bodies missing from
the byte registry). All addresses are ELF virtual addresses, ends exclusive.
No node or visor execution, keys, network or chain use.

## Question

The [RE-001 liner packet](../RE-001-node115-consensus-liner-abbreviation/README.md)
maps the 375-byte body `0x4ec7ff0..0x4ec8167` (`node/src/consensus/liner.rs:269`)
semantically but makes no compiled-equivalence claim, and the body had no window in
`research/byte-windows.json`. Can independently authored Rust reproduce it?

## Result

| Window | Length | Raw equal | Relocation bytes | Equal outside relocations | Qualified |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x4ec7ff0..0x4ec8167` | 375 / 375 | 339 | 36 (9 sites) | **337 / 339** | no |

This is a partial packet: the window is **not** added to
`research/byte-windows.json`, whose first-party census admits only
relocation-qualified windows. It is **not** relocation-qualified: two non-relocation bytes
differ, at offsets 185 and 187 (`0x4ec80a6`). The target tests the prefix slice
boundary as `cmp byte [rbx+rcx],0xbf; jle panic`; the rebuild emits
`cmp byte [rbx+rcx],0xc0; jl panic`. Both reject exactly the signed bytes
-128..-65 (UTF-8 continuation bytes), so the branch is semantically identical;
only the LLVM predicate form differs. Every other instruction, the frame, the
branch layout and the 9 relocation sites agree.

## Observations

- FDE pc=0x4ec7ff0..0x4ec8167 (readelf in the RE-001 packet `fdes.readelf.txt`; unwind index row 96486).
- Relocation sites resolve to the same roles on both sides (`rebuild.py`, `records.json`):

| Offset | Kind | Target destination | Rebuild destination |
| ---: | --- | --- | --- |
| 218, 328 | PC32 | Location `0x649dce0` / `0x649dcc8` to liner.rs 269:50 / 269:33 | own Location records |
| 253 | PC32 | `0x5616320`, 19-byte `<&T as Display>::fmt` | same 19 bytes except its GOT displacement |
| 280 | PC32 | template `0x435d5c` = `c0 02 2e 2e c0 00` | same six template bytes |
| 294 | GOTPCREL | slot `0x64df6e8` to `0x141e3a0` | `alloc::fmt::format::format_inner` |
| 313, 363 | GOTPCREL | slot `0x64df4a0` to `0x635de30` | `_rjem_sdallocx` (jemalloc, flags edx=0) |
| 339 | GOTPCREL | slot `0x64df670` to `0x16806c0` | `core::str::slice_error_fail` |
| 371 | PLT32 | PLT `0x63f0a50` (unwind resume) | `_Unwind_Resume` PLT |

## Inferences

- Source shape: length above 20 and a `0x` prefix, std `floor_char_boundary(6)` for
  the prefix and an explicit forward `is_char_boundary` loop from `len - 4` for the
  suffix, then a two-argument format with a `..` separator and drop of the input.
  Std `ceil_char_boundary`, a manual floor loop, `(1..=6).rev().find`, edition 2024,
  named format arguments, `split_at` and a `&str` helper either reproduce the same
  result or diverge further (see `validation.txt`).
- Build conditions: rustc 1.95.0, release ThinLTO with overflow checks, explicitly set
  `codegen-units=16` (the implicit default produced a 409-byte body), the
  `tikv-jemallocator` 0.6.0 global allocator, and an address-taken function so the
  out-of-line Rust ABI (`mov rax, rdi` on return) is kept.

## Unknowns

- What source or pass order yields the `sgt -65` predicate form at `0x4ec80a6`.
- Callers of `0x4ec7ff0`, and whether the explicit-CGU dependence reflects the
  original build configuration, are not established here.

## Reproduce

```sh
P=research/work-items/RE-008-node115-consensus-liner-abbreviation-bytes
(cd $P && sha256sum -c MANIFEST.sha256)
python3 -B $P/rebuild.py            # recompare committed excerpt and negative controls
python3 -B $P/rebuild.py --build    # rebuild under work/ and regenerate records
(cd $P && CARGO_TARGET_DIR=$PWD/../../../work/re008-liner-test cargo +1.95.0 test --offline --locked)
python3 -B -m unittest tests.test_node115_consensus_liner_abbreviation_bytes
make verify test catalogue-check
```

Negative controls in `rebuild.py`: a flipped matching non-relocation byte lowers the
equal count by one and a truncated body is rejected by `byte_progress.compare`.
No component gate changes.

# RE-005 — Node #115 first-party `ForwardFrame` and `Body9` encoders (`0x581ec90`, `0x581f160`, `0x581dc30`)

- **Target:** `artifacts/node/115/hl-node` (Linux x86-64 ELF, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Compiler:** `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021 -Copt-level=3 -Coverflow-checks=on -Clto=thin -Ccodegen-units=4`.
- **Component & Attribution:** `serialization` (issue `#3907`) — all 3 FDEs are **first-party** clean-room consensus-frame wire encoders registered in `research/byte-windows/fp-serialization.json`.
- **Scope & Match Basis:** **Relocation-qualified (`normalized_only`)** for 3 previously unregistered `serialization`-owned `.eh_frame` FDEs totalling **4,632 B** (`0` non-relocation byte diffs across all 100 relocation sites; bodies stay unlinked, no raw-equal claim).

## Observed Target FDEs

| FDE Start..End | Bytes | Relocs | Model | Key Target Callees |
| --- | ---: | ---: | --- | --- |
| `0x581ec90..0x581f151` | 1,217 | 33 | `<ForwardFrame as Encode>::encode<Sizer>`: `[u8; 20]` origin + 7-variant consensus `Body7` (niche in `Block`'s `Vec` at `+0`) | `0x58220e0`, `0x5822b90`, `0x5967f70`, `0x59677c0`, `0x5967290`, `0x5966cd0`, `0x59668d0`, `0x5200810`, `0x5b56070`, `0x58290f0`, `0x58267a0` |
| `0x581f160..0x581f797` | 1,591 | 26 | `<ForwardFrame as Encode>::encode<VecEnc>`: identical `ForwardFrame` writing to `VecWriter` (`reserve` + `copy_nonoverlapping` + `set_len`, inline `u32 < 251` fast path) | `0x5822910`, `0x59681d0`, `0x59676c0`, `0x5967060`, `0x5966b90`, `0x5966a30`, `0x51ffde0`, `0x5b561e0`, `0x5b5b360`, `0x58263c0`, `0x5963a10` |
| `0x581dc30..0x581e350` | 1,824 | 41 | `<Body9 as Encode>::encode<Sizer>`: 9-variant consensus message enum (`size_of == 0x178`), including `Signed<BlockHeader> + [u8; 20]`, `PairMainSecond`, inlined `PairRecInner`, and `{ [u8; 32], usize }` | `0x58220e0`, `0x5822b90`, `0x5967f70`, `0x5967290`, `0x59668d0`, `0x5200810`, `0x5966cd0`, `0x59677c0`, `0x4fb64c0`, `0x5b56070`, `0x58267a0` |

## Observations vs Inferences

- **Observations (binary-grounded):**
  - Exact `.eh_frame` FDE extents (`1,217 B`, `1,591 B`, `1,824 B`), all jump tables (`0x935b24`, `0x935b00`), `.rodata` tag constants, `.data.rel.ro` panic locations, `.got` slots (`panic_const_add_overflow`, `memcpy`), and all outbound `PLT32` call destinations (every single callee is a registered `#115` `.eh_frame` FDE).
  - `0x581ec90` is called directly by `0x542cfc0` arm 0 (`RE-005-node115-serialization-enum-size-encoders`); `0x581dc30` is called in the pass-1 element loop of bracketed residual `0x5823210`; `0x581f160` is the `VecWriter` twin documented in `src/bincode-fork/src/forward.rs`.
- **Inferences (placeholder names):**
  - Clean-room type names (`ForwardFrame`, `Body7`, `Body9`, `SigRef`, `Signed`, `TcOrTimeout`, `PairRecInner`, `HashNum`) reflect observed layouts and wire order, not recovered upstream identifiers.
- **Remaining unknowns / open gates:**
  - Relocations are verified against target sections and `.eh_frame` FDE starts, not linked/placed; independent placement + `.eh_frame`/LSDA parity remain open for `identity: true`.

## Verification

```bash
python3 research/work-items/RE-005-node115-serialization-forward-frame-encoders/rebuild.py --rebuild
python3 research/work-items/RE-005-node115-serialization-forward-frame-encoders/rebuild.py --check
python3 research/work-items/RE-005-node115-serialization-forward-frame-encoders/rebuild.py --negatives
python3 -m unittest tests/test_serialization_forward_frame_encoders_115.py
```

Negative controls verify 5 independent rejections: reversed `SigRef` evaluation order vs `0x581ec90`, cross-target `forward_size` vs `0x581f160`, cross-target `forward_vec` vs `0x581ec90`, `Body9` missing the `V2` trailing `[u8; 20]` vs `0x581dc30`, and a 1-bit flip in `bodies.bin`.

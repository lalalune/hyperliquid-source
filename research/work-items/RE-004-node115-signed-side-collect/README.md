## RE-004 (#3908): node #115 signed-side collect closure 0x2427bc0, rebuilt from source

- **Component ID**: `assets` (GitHub issue `#3908`). Owner table (RE-001-node115-function-owners): lead `crate:indexmap` by rule library-location, because the only Location the body loads is the indexmap entries bounds check. The closure itself is first-party: it walks the spot-id `FastMap` and the 272-byte market rows that the sibling `collect` 0x2427190 (RE-004-i3908-b12, registered as assets) walks. Its only caller 0x2346ea0 is an exchange lead (uncompared). Attribution to assets follows the sibling and is an inference.
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; the bound is the exact `.eh_frame` FDE (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo build --release --target x86_64-unknown-linux-gnu --offline --locked --manifest-path harness/Cargo.toml`, opt-level 3, overflow-checks, thin LTO, `l1` crate codegen-units 256 (as in batch 12), indexmap 2.10.0 / hashbrown 0.15.4 vendored, `tikv-jemallocator` 0.6.0 global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, `RUSTFLAGS=-C save-temps` only to keep the post-LTO objects, CARGO_INCREMENTAL=0.
- **Claim status**: the byte comparison is an observation; names, the callee's meaning and the unread fields of the market row are inferences. No gate is flipped.

## Result

One complete FDE, `0x2427bc0..0x2427ce9`, 297 B. The compiled body has the same length; 278 B are raw-equal and the 19 differing bytes all lie in the 5 relocation fields (hash lookup call, GOT callee, `RawVec::grow_one` GOT slot, the panic Location and the `panic_bounds_check` GOT slot). 0 bytes differ outside relocations; the normalized disassembly is equal, 80 instructions each (`offline.log`). Relocation targets are masked, not placed.

| FDE | Bytes | Raw-equal | Reloc sites | Attribution | Reconstruction |
| --- | ---: | ---: | ---: | --- | --- |
| `0x2427bc0..0x2427ce9` | 297 | 278 | 5 | first-party (assets, inferred) | `keep_2427bc0` in `harness/l1/src/sign.rs` |

## Observed semantics (from the target)

- Arguments: `&mut &mut Ctx` (rdi) and `&u64` (rsi); returns a bool in al (true = stop the fold). Called directly at 0x2346efb and 0x2346f3f inside 0x2346ea0.
- `Ctx` words: +0 the spot map, +8 the market `Vec`, +0x10 a pointer to a u64 (passed as the callee's third argument), +0x18 a pointer passed as the callee's first argument, +0x20 a 20-byte value copied to the stack and passed by pointer, +0x28 the output `Vec<u64>`.
- The map lookup is the indexmap one with a single-entry fast path and hash `(k * 0xf1357aea2e62a9c5).rotate_left(20)` (the `Fast` hasher of batch 12). Entries are 24 B with the index at +0x10.
- A missing id, an index past the market `Vec` length, or a row whose first u32 is 2 returns false.
- Otherwise the callee in GOT slot 0x64e4e80 returns an i64 `s`. If `s != 0` and `(s > 0)` equals the byte at row +0xd2, the closure returns true. In every other case it pushes the id and returns false.

## Modelling assumptions

- `Market` is a `repr(C)` layout stand-in (tag u32, placeholders, a bool at +0xd2, 272 B total). `Pos` and `signed` are stand-ins for the GOT callee; its body is not claimed. Calling the flag `is_buy` is a guess from shape.
- The source order matters for the scheduling of four loads (see variants in `offline.log`): the committed body reads the token, then the position pointer, then copies the user, then reads the flag, and writes the test as `keep = s == 0 || (s > 0) != is_buy`. Other orders give 11 to 34 differing disassembly lines.

## Limitations

- Only codegen-units 256 for `l1` was used (batch 12's setting); other unit counts are untested.
- The caller 0x2346ea0 and the callee behind GOT slot 0x64e4e80 are not reconstructed or claimed.
- Nothing from the captured binary was executed.

## Replay

```sh
p=research/work-items/RE-004-node115-signed-side-collect
PYTHONDONTWRITEBYTECODE=1 python3 $p/census.py --verify --rebuild
(cd $p && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 tools/run_tests.py --only tests/test_assets_signed_side_collect_115.py
```

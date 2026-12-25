## RE-007 (risk): node #115 L1Map IterMut settle pass 0x4205de0, rebuilt from source

- **Component ID**: `risk`. Owner table (RE-001-node115-function-owners): lead `component:risk` by rule callers-first-party; the only caller 0x4473d10 is proved risk. Found on the `assets` part list of issue `#3908` (address proximity only); its callee 0x4206f70 is registered as assets (`count::change`, RE-004 i3908-b10).
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; the bound is the exact `.eh_frame` FDE (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo build --release --target x86_64-unknown-linux-gnu --offline --locked --manifest-path harness/Cargo.toml`, opt-level 3, overflow-checks, thin LTO, `l1` crate codegen-units 256, `tikv-jemallocator` 0.6.0 global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, `RUSTFLAGS=-C save-temps` only to keep the post-LTO objects, CARGO_INCREMENTAL=0.
- **Claim status**: the byte comparison is an observation; names, field meanings and the stand-in callee are inferences. No gate is flipped.

## Result

One complete FDE, `0x4205de0..0x4205f44`, 356 B. The compiled body has the same length; 348 B are raw-equal and the 8 differing bytes lie in the relocation fields of the 3 direct calls (two to `IterMut::next`, one to the callee). 0 bytes differ outside relocations; the normalized disassembly is equal, 105 instructions each (`offline.log`). Relocation targets are masked, not placed. The harness's `IterMut::next` instance is 588 B, the size of the registered 0x45050e0 (foundation, not re-registered here).

| FDE | Bytes | Raw-equal | Reloc sites | Attribution | Reconstruction |
| --- | ---: | ---: | ---: | --- | --- |
| `0x4205de0..0x4205f44` | 356 | 348 | 3 | first-party (risk) | `pass_4205de0` in `harness/l1/src/iterm.rs` |

## Observed semantics (from the target)

- Arguments: a holder (rdi) whose first 32 bytes are an `L1Map<u64, V>` (word 0 equal to `i64::MIN` selects the B-tree, else a `VecDeque` of 72-byte pairs: cap, buffer, head, length) and whose +0x20 is passed on by address; a pointer to 20 bytes (rsi); two more pointers (rdx, rcx).
- It builds the 9-word `IterMut` and calls 0x45050e0 until it returns `None`.
- For each value whose first u32 is 0: it reads the word at +0x10; when that is non-zero it stores 0 at +0x10 and 16 zero bytes at +0x20. It then calls 0x4206f70 with the key, the old word, `false` (edx = 0), holder+0x20, the rdx pointer and a pointer to a 32-byte stack copy of (the 20 bytes, the rcx pointer at +0x18).

## Modelling assumptions

- `V` is a `repr(C)` layout stand-in (tag u32 and seven u64 words). The context is `repr(C)` (user first, pointer at +0x18): without it rustc puts the pointer first and 46 disassembly lines differ. Whether the node's type is `repr(C)` or has another layout reason is not known.
- The callee `settle` is a stand-in with `black_box` on all arguments. A second caller passing `true` (`settle_all`) is a build device: with one caller the flag is constant-folded away. The node passes the literal 0, so the callee has other callers there too (0x4206f70 has at least 8 direct callers).
- `other_pass` is a second user of `IterMut` so that `next` stays out of line.

## Limitations

- Only codegen-units 256 for `l1` was tried; the key may be read as `for (&k, v)` or `let k = *k` inside the branch (both equal, `offline.log`).
- The caller 0x4473d10 and the callee 0x4206f70 are not claimed here.
- Nothing from the captured binary was executed.

## Replay

```sh
p=research/work-items/RE-007-node115-iter-settle-pass
PYTHONDONTWRITEBYTECODE=1 python3 $p/census.py --verify --rebuild
(cd $p && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 tools/run_tests.py --only tests/test_risk_iter_settle_pass_115.py
```

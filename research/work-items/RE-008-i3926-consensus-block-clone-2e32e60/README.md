# RE-008 · #3926 · Consensus Block clone exact match at 0x2e32e60

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This packet closes the sole non-relocation-qualified window in `consensus`
(`0x2e32e60..0x2e332cd`, 1,133 bytes, whole FDE), upgrading the prior
[unmatched candidate](../RE-008-node115-consensus-block-clone-candidate-2e32e60/README.md)
(221 differing bytes in 30 runs) to **0 differing bytes outside its 16 four-byte
relocation fields (1,069 / 1,069 fixed bytes equal, 16 / 16 relocations resolved)**.

## Root cause of the 221-byte candidate diff

In the prior candidate, the 12 bytes at offsets `0x110..0x11c` were modeled as two
separate fields (`word110: u64` + `word118: u32`) declared after `parent: Parent`.
Because `u64` has alignment 8, moving `word110` before `parent` altered the struct
layout (`parent` shifted from `0x18`), whereas leaving `word110`/`word118` after
`parent` caused `#[derive(Clone)]` to copy `0x110..0x11c` after `parent` instead of
between `transactions` and `parent` — producing 221 differing bytes in 30 runs.

Modeling `0x110..0x11c` as a single 12-byte, alignment-4 `Time` value
(`{ date: NonZeroI32, secs: u32, nanos: u32 }`, matching `chrono::NaiveDateTime`)
declared **before** `parent`:

```rust
#[derive(Clone)]
pub struct Block {
    pub transactions: Vec<Digest>, // 0x00, 24 B, align 8
    pub time: Time,                // 0x110, 12 B, align 4 (declared before parent)
    pub parent: Parent,            // 0x18, 248 B, align 8
    pub address: Address,          // 0x11c, 20 B, align 1
}
```

causes `#[repr(Rust)]` to keep `parent` at `0x18` and place `time` at `0x110`, while
`#[derive(Clone)]` clones `time` immediately after `transactions` and before `parent`.
Every single differing byte — including the `rdx` register choice and swapped `xmm0`/`xmm1`
stores at `[rbx+0x68]`/`[rbx+0x78]` — snaps to 0 diffs.

## Result

| Metric | Prior candidate | This packet (`0x2e32e60`) |
| --- | ---: | ---: |
| FDE extent | 1,133 bytes | 1,133 bytes |
| Relocation fields (4 B, addend -4) | 16 (64 B) | 16 (64 B) |
| Relocations resolved to #115 targets | 16 / 16 | 16 / 16 |
| Raw-equal non-relocation bytes | 848 / 1,069 | **1,069 / 1,069** |
| Differing bytes outside relocations | 221 (30 runs) | **0 (0 runs)** |
| Byte corruption controls passed | 1,069 / 1,069 | **1,069 / 1,069** |

## Negative controls

- **16 node codegen units** (`-Ccodegen-units=16`): retains a `Vec` capacity check that
  #115 omits and grows to `1,197` bytes (fails extent check).
- **Prior candidate layout** (`word110: u64`, `word118: u32` after `parent`): reproduces
  the exact `221` differing bytes in `30` runs.
- **1,069 single-byte XOR controls**: flipping every non-relocation byte changes
  `differing_bytes` by `+1`.

## Limits & safety

- Static ELF read and offline `rustc +1.95.0` compilation only; no captured binary
  execution, keys, or networking.
- `source/rules.rs` carries `#![forbid(unsafe_code)]`; `source/node.rs` retains only the
  `#[global_allocator]` jemalloc ABI shim (`SizedAlloc`) needed to emit `_rjem_malloc`
  and `_rjem_sdallocx` references matching the #115 target allocator.
- The prior unmatched candidate packet is preserved untouched per repository evidence rules.

## Reproduce

```sh
python3 -B -O research/work-items/RE-008-i3926-consensus-block-clone-2e32e60/verify.py
python3 -B -O research/work-items/RE-008-i3926-consensus-block-clone-2e32e60/verify.py --rebuild
(cd research/work-items/RE-008-i3926-consensus-block-clone-2e32e60 && sha256sum -c MANIFEST.sha256)
python3 -B -O -m unittest tests/test_consensus_i3926_block_clone_2e32e60_115.py
```

# RE-007 #3920 · DEX book entry constructor 0x38cca40: same-extent candidate

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Offline only: no captured binary is executed.

**Result: partial.** A cargo build of the constructor projection gives a body of the same length as the #115 FDE
`[0x38cca40, 0x38ccc1d)` (477 B). Under `tools/byte_progress.py` `compare`, 405 of 434 non-relocation bytes are
equal (408 of 477 raw). The window is **not** relocation-qualified. It replaces the 476 B extent-mismatch entry from
[RE-007-node115-m-dex-registry-a](../RE-007-node115-m-dex-registry-a/README.md): that packet's `candidate.json` shard
is dropped from `research/byte-windows.json`, and its files stay as they were.

## Observations (offline.log)

- Five instructions differ outside relocation fields: the two argument copies (`mov r14, rdx; mov r15, rsi` in #115,
  registers swapped here) and the order of the stores to `+0x110` (rsi) and `+0x108` (rdx) around the VecDeque at
  `+0xe8`. #115 stores `+0x110` first.
- 10 relocation fields (43 B): the empty-group loads (two pairs), the KEYS `GOTTPOFF` site with its IE->LE
  relaxation, the out-of-line KEYS initializer, two drop helpers, `_Unwind_Resume` and `panic_in_cleanup`.
- Negative controls (`controls.sh`): without overflow checks the body is 471 B and has no `panic_in_cleanup` pad;
  with one codegen unit the KEYS initializer is inlined and the body is 479 B.
- The rebuild reproduces the committed `body.bin` and relocation list in a fresh target directory.

## Inferences

- #115 calls `0x3f11000`, a 0x53 B function that tests a TLS state byte, calls getrandom (`0x5c9fdb0`, 16 bytes,
  flags 1) and sets the state to 1. That is the lazy-TLS initializer behind `std::hash::RandomState::new`. It stays
  out of line only when the constructor and its other users are in different codegen units, as in a cargo build.
- The cleanup helper `0x38eea60` frees a hashbrown table with checked bucket arithmetic (it panics when the mask is
  all ones), then a Vec of 24-byte entries. That is `IndexMap<K, V, S>` with a zero-sized `S` (an FxIndexMap:
  `entries` Vec plus `indices` table, 56 B) built with overflow checks on. The `panic_in_cleanup` pad in #115
  exists because this drop can unwind.
- `0x38ed080` drops a `[VecDeque<_>; 2]` (two 32-byte elements in a loop).
- Layout of the 0x120-byte value: FxIndexMap 0x00, Vec 0x38, std HashMap 0x50 (table 0x50, keys 0x70), Vec 0x80,
  two words 0x98, two VecDeques 0xa8, VecDeque 0xe8, rdx 0x108, rsi 0x110, zero 0x118.

## Unknowns and limits

- Element types are stand-ins: `IndexMap<u64, u64>`, `Vec<[u64; 3]>`, `HashMap<u32, u32>`, a 136-byte row with a
  Vec, `VecDeque<u64>`. The real payload types and field names are open.
- The remaining store-order and register difference was not resolved. Tried without success: the order of literal
  fields; nested tail structs; `repr(Rust)` layouts with a niche type at `+0x108`. Those reproduce the #115 store
  order but move the sret pointer from rbx to r14 (not committed).
- `co1..co5` and `ds1..ds3` in `harness/src/main.rs` are build devices (more users of `RandomState::new` and of the
  sides drop). They make no claim about the node.

## Files

| File | Role |
| --- | --- |
| `harness/` | Cargo project; Cargo.lock pins indexmap 2.7.1, hashbrown 0.15.2, rustc-hash 2.1.0 |
| `extract.py` | Rebuilds with `-C save-temps` and extracts the `book` STT_FUNC body and relocations; `--check` compares |
| `controls.sh` | Negative controls |
| `body.bin` | Extracted 477 B object body |
| `windows.json` | Registry shard and relocation records |
| `check.py` | Offline comparison against #115 with the registry's `compare` |
| `offline.log` | Commands and outputs |

Replay at the repository root: `python3 research/work-items/RE-007-node115-dex-book-ctor-same-extent/check.py` (offline, no toolchain), then, with rustc 1.95.0 and the
crates available, `python3 research/work-items/RE-007-node115-dex-book-ctor-same-extent/extract.py work/dex-book-ctor --check` and `sh research/work-items/RE-007-node115-dex-book-ctor-same-extent/controls.sh work/dex-book-ctor-controls`.

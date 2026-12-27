# RE-006 #3915: placed-order clone + book insert wrappers `0x5187640` and `0x5187ac0`

- Component ID: `orderbook` (issue `#3915`, closing the two aligned unmatched same-extent candidate windows previously registered by [RE-006-node115-orderbook-placed-insert-candidate](../RE-006-node115-orderbook-placed-insert-candidate/))
- Target release and full SHA-256: Linux x86-64 `hl-node` #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`, strictly read-only)
- Source commit / reference commit: `5a7bffa709f37f4650bee7810065302e18291875` (no reference source)
- Claim status: **observation** for the full-FDE byte-for-byte match outside 15 four-byte relocation fields per twin (`2,168/2,168` non-relocation bytes equal, `2,176/2,288` raw-equal, `480/480` instructions matched, and `40/40` `.gcc_except_table` LSDA bytes equal for each twin) and for `drop_in_place<Placed>` (`0x51c7af0`, 62 B) equality; **inference** for the stand-in Rust type/field names, the 27-unit-variant `OrderError` niche model, and the exact upstream form of the compiled-out `fills`/`non_user_cancels` emptiness check; **unresolved** for the inner 15,921-byte book-insert bodies (`0x590da50`, `0x5905cf0`), which remain ABI stand-ins.
- Scope included and excluded:
  - Included: complete `.text` FDEs `0x5187640..0x5187ab8` (1,144 B, LSDA `0x392b50` 40 B) and `0x5187ac0..0x5187f38` (1,144 B, LSDA `0x392b78` 40 B), both registered under `orderbook`, preserving the superseded partial candidate entries verbatim in `prior_candidate` of `research/byte-windows/orderbook-placed-insert-candidate.json`.
  - Excluded: the third monomorphization `0x2d1ea60` (1,013 B, internal-linkage calling convention), the two 15,921-byte book-insert callees (`0x590da50`, `0x5905cf0`), and the callers (`0x5185700`, `0x51866a0`, `0x58dd1e0`, `0x58ddbc0`). No component gate (`orderbook.gates.identity`) is changed.

## Reproduce

Requires `rustc +1.95.0` (`rustc 1.95.0 (59807616e 2026-04-14)`, LLVM 22.1.2) with the `x86_64-unknown-linux-gnu` target and Python 3 (standard library only; no external Rust or Python packages, 100% offline). Static analysis only: `artifacts/node/115/hl-node` is read as data and never executed; nothing built is linked or run.

```sh
P=research/work-items/RE-006-node115-orderbook-placed-insert-5187640
# Verify committed bodies, records, LSDA, relocation targets, and all 2,168 byte-flip rejections (no build):
python3 -B $P/verify.py --self-test

# Full offline two-build determinism check + verification + negative controls:
python3 -B $P/verify.py --rebuild --self-test

# Or compile once with build.sh and verify the post-ThinLTO objects directly:
sh $P/build.sh work/placed-insert-5187640
python3 -B $P/verify.py --objects work/placed-insert-5187640 --self-test

# Packet manifest and offline unit tests:
python3 -B tools/verify_packets.py
python3 -B tools/run_tests.py --only tests/test_orderbook_placed_insert_5187640_115.py tests/test_placed_insert_candidate_115.py
```

Recorded output of `verify.py --rebuild --self-test` is committed verbatim in [offline.log](offline.log).

## Evidence

### Target coordinates and FDE boundaries

| Window ID | `.text` VA range | Size | Target body SHA-256 | LSDA VA (`.gcc_except_table`) | LSDA SHA-256 (40 B) | Callers in `#115` | Inner insert callee |
|---|---|---|---|---|---|---|---|
| `node115-re006-placed-insert-5187640` | `0x5187640..0x5187ab8` | 1,144 B | `2145e1f599eb00c2e1545b275395eea15df18f1b3c7a37a50d268a156387b820` | `0x392b50` | `e304bb9ca2be2e19a8ce016377ca6a73b6f28c9a386cc3ad982e057f99bf935e` | `0x518636a` (`0x5185700`), `0x58ddaff` (`0x58dd1e0`) | `0x590da50` (15,921 B) |
| `node115-re006-placed-insert-5187ac0` | `0x5187ac0..0x5187f38` | 1,144 B | `b41daea090bc5d421be95f158096475e0f63d8880d670a996c8d5c612aa564b6` | `0x392b78` | `e304bb9ca2be2e19a8ce016377ca6a73b6f28c9a386cc3ad982e057f99bf935e` | `0x518730a` (`0x51866a0`), `0x58de4df` (`0x58ddbc0`) | `0x5905cf0` (15,921 B) |

### Root cause of the previous 39-byte mismatch (`+0x375..+0x3c1`)

In the prior partial candidate ([RE-006-node115-orderbook-placed-insert-candidate](../RE-006-node115-orderbook-placed-insert-candidate/)), 1,045/1,084 non-relocation bytes matched per twin and all 39 differing bytes lay inside a single 76-byte (12-instruction) run at `+0x375..+0x3c1` that moves the `0x58`-byte (`88`-byte) `Ok` insert success value from `[rsp + 0xa0]` to `[r14]`.

Disassembling `drop_in_place<BookInsertSuccess>` (`0x51b2f70` / `0x59487f0`) and callers `0x51863a0` / `0x54c95c9` gives the exact `0x58`-byte success layout:
- `+0x00..+0x18` (24 B): `fills: Vec<Fill>` (`cap` at `+0x00`, `ptr` at `+0x08`, `len` at `+0x10`; element size `0x288` B)
- `+0x18..+0x38` (32 B): `non_user_cancels: NonUserCancels` (`Small(VecDeque)` / `Large(BTreeMap)`: discriminant/cap at `+0x18`, root/ptr at `+0x20`, height/head at `+0x28`, `len` at `+0x30`)
- `+0x38..+0x40` (8 B): `oid: u64`
- `+0x40..+0x51` (17 B): `cloid: Option<[u8; 16]>`
- `+0x51..+0x52` (1 B): `is_new_resting_oid: bool` (+ 6 B trailing padding `+0x52..+0x58`)

In `#115` (`0x5187640`, `0x5187ac0`, and also the internal-linkage third copy `0x2d1ea60`), the `Ok` copy at `+0x375..+0x3c1` is **not** a single 88-byte `llvm.memcpy`; instead, it splits at the exact three 8-byte words read by `fills.is_empty()` (`+0x10`) and `non_user_cancels.is_empty()` (`+0x18` tag and `+0x30` length):
- `+0x00..+0x10` (16 B `movups`): `fills.buf` (`RawVec`), before `+0x10`
- `+0x20..+0x30` (16 B `movups`): `non_user_cancels` middle words, between `+0x18` and `+0x30`
- `+0x30..+0x38` (8 B `mov rax` load before `+0x38`, `mov [r14+0x30], rax` store at the end): `non_user_cancels.len`
- `+0x38..+0x58` (32 B `movups xmm0, xmm1` stored `+0x48` then `+0x38`): unsplit copy of `oid`, `cloid`, `is_new_resting_oid`, and trailing padding
- `+0x10..+0x20` (16 B `movups` after `+0x38..+0x58`): `fills.len` (`+0x10`) and `non_user_cancels` tag (`+0x18`), vectorized together by LLVM's `SLPVectorizer` into `load/store <2 x i64>`

Evaluating `!v.fills.is_empty()` and `!v.non_user_cancels.is_empty()` before a compiled-out/empty branch inside `match inner(a, p, None, c, d)` causes LLVM `SROA` to split the `0x58`-byte success temporary at `+0x10`, `+0x18`, and `+0x30`, `SimplifyCFG` to eliminate the empty branch completely, and `SLPVectorizer` to combine the `+0x10` and `+0x18` stores. This also eliminates the artificial `conv` helper needed by the prior candidate because `match ... { Ok(v) => ..., Err(_e) => None }` already places the `Err` loads above the `None` tag store.

## Implementation and comparison

- Source: [harness/main.rs](harness/main.rs) (safe Rust except the pure-Rust `GlobalAlloc` shim forwarding to `_rjem_malloc`, `_rjem_mallocx`, `_rjem_sdallocx`, matching `tikv-jemallocator 0.6.0` layout flags; zero external crates, no `Cargo.lock` registry packages, no inline assembly).
- Build: [build.sh](build.sh) invokes `rustc +1.95.0 --edition 2024 --target x86_64-unknown-linux-gnu --crate-name placedins --crate-type=bin -Copt-level=3 -Clto=thin -Coverflow-checks=yes -Ccodegen-units=16 -Crelocation-model=pic -Csave-temps -Clinker=true main.rs`.
- Two-build determinism: `verify.py --rebuild` runs `build.sh` twice in separate fresh temporary directories and confirms identical `bodies.bin` (`0505ad2eb1d93c8f9f507032069a5e4889453944e4d3f4e007a00ef043b85f72`, 1,144 B) and `records.json`.
- Relocation closure (15 four-byte PC-relative/GOT fields = 60 B masked per window; 1,084/1,084 non-relocation bytes equal):
  - `2x` `R_X86_64_GOTPCREL` (`+0x04d`, `+0x124`): `.got` `0x64df498` -> `.rela.dyn` `R_X86_64_RELATIVE` `0x141e264` (`alloc::raw_vec::handle_error`)
  - `2x` `R_X86_64_GOTPCREL` (`+0x0a7`, `+0x17c`): `.got` `0x64df480` -> `.rela.dyn` `R_X86_64_RELATIVE` `0x6355830` (`_rjem_malloc`)
  - `2x` `R_X86_64_GOTPCREL` (`+0x0d5`, `+0x1b9`): `.got` `0x64df508` -> `.rela.dyn` symbol `memcpy`
  - `4x` `R_X86_64_GOTPCREL` (`+0x36f`, `+0x3d7`, `+0x3f4`, `+0x451`): `.got` `0x64df4a0` -> `.rela.dyn` `R_X86_64_RELATIVE` `0x635de30` (`_rjem_sdallocx`)
  - `2x` `R_X86_64_PLT32` (`+0x459`, `+0x46c`): `0x51c7af0` (`drop_in_place<Placed>`, 62 B, **reproduced byte-equal** by this build, `callee_equal: true`)
  - `2x` `R_X86_64_PLT32` (`+0x461`, `+0x474`): `0x63f0a50` (`.plt` `_Unwind_Resume`)
  - `1x` `R_X86_64_PLT32` (`+0x340`): `0x590da50` / `0x5905cf0` (15,921 B book insert, **not reproduced** here; `inner` is an ABI stand-in, `callee_equal: false`)
- Negative and corruption controls (`verify.py --self-test`):
  - Exhaustive single-byte corruption: flipping any of the 1,084 non-relocation bytes in `0x5187640` or `0x5187ac0` (2,168/2,168 flips) is rejected.
  - 9 structural negative controls all rejected: flipped body byte, wrong target digest, shifted start, dropped relocation, wrong callee size, wrong callee, wrong GOT import, corrupted LSDA digest, duplicate window.

## Results and limitations

| Metric | Prior partial candidate (`RE-006-node115-orderbook-placed-insert-candidate`) | This matched packet (`RE-006-node115-orderbook-placed-insert-5187640`) | Delta |
|---|---|---|---|
| Windows matched (relocation-qualified) | `0/2` (`0 B`) | `2/2` (`2,288 B`) | `+2` windows (`+2,288 B`) |
| Raw equal bytes | `2,098/2,288` (`1,050` + `1,048`) | `2,176/2,288` (`1,089` + `1,087`) | `+78 B` |
| Equal non-relocation bytes | `2,090/2,168` (`1,045` + `1,045`) | `2,168/2,168` (`1,084` + `1,084`) | `+78 B` (`0` diffs) |
| Matched instructions | `456/480` (`228` + `228`) | `480/480` (`240` + `240`) | `+24` instructions |
| `.gcc_except_table` LSDA match | `40/40 B` each | `40/40 B` each (`0x392b50`, `0x392b78`) | preserved |

- **Limitations & unknowns**:
  - The 15,921-byte inner book-insert callees (`0x590da50` / `0x5905cf0`) are modeled as an ABI stand-in (`inner`), not reconstructed here.
  - Type/field names (`Placed`, `Head`, `NonUserCancels`, `OrderError` variant names) and the exact upstream reason the `fills`/`non_user_cancels` emptiness check compiles out (for example, a compiled-out testing/logging/aux branch) remain inferred from ABI and SROA behavior rather than observed from symbols.
  - `orderbook.gates.identity` remains `false`; no gate change is requested.
- **Next question**: Can the same clean-room `BookInsertSuccess` / `OrderError` / `Placed` definitions be composed with the internal-linkage third copy (`0x2d1ea60`, 1,013 B) inside its caller CGU (`0x2d1d880` / `0x2d21c80`) to close the third twin as well?

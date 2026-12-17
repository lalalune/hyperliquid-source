# RE-004: node #115 fee bodies 0x3c1a250, 0x3c1a3f0 and 0x3c18260, rebuilt to relocation-qualified identity

- Component: `fees` (issue #3913, identity gate). Work queue RE-004.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo +1.95.0 rustc --release --offline --locked -p fee_credit_115 -- --emit=obj` (opt-level 3, overflow checks on, default codegen units, no LTO). Dependencies locked in `harness/Cargo.lock`: indexmap 2.10.0, hashbrown 0.15.2, equivalent 1.0.3.
- Source: independently authored MIT Rust in `harness/` (no unsafe code). No captured binary is executed.
- Behaviour of the two credit functions is the subject of the merged packet `fees-credit-distribution-115`; this packet is about compiled bytes only.

## Result

| Window | Name (inferred) | Bytes | Raw-equal | Relocation-masked | Non-relocation equal | Unwind rows |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `0x3c1a250..0x3c1a3eb` | `FeeTracker::credit_fee_secondary` | 411 | 368 | 52 | 359/359 | FDE length 0x5c, 16/16 rows equal |
| `0x3c1a3f0..0x3c1a50b` | `FeeTracker::credit_fee_extra` | 283 | 260 | 28 | 255/255 | FDE length 0x4c, 16/16 rows equal |
| `0x3c18260..0x3c18389` | `FeeTracker::user_fee_state` | 297 | 282 | 16 | 281/281 | FDE length 0x28, 7/7 rows equal |

All three bodies are **relocation-qualified, not raw-equal**: every byte outside the 13 + 7 + 4 four-byte relocation fields is equal, compared with `tools/byte_progress.py::compare` (PLT32, PC32 and GOTPCREL fields only, no relaxations). These are 3 of the 32 core `fees` FDEs listed in `RE-004-node115-fees-closure/records.json`; with `0x36e1b10` that makes 4/32 core FDEs byte-matched.

## Observations (from target bytes)

- Both functions inline `IndexMap::entry` for the per-user map at `self+0xb0` (entries `Vec` at +0xb0, hashbrown indices at +0xc8, `RandomState` keys at +0xe8/+0xf0) but call `IndexMap::hash` (`0x4717440`, taking the two key words by value), `RawTable::find` (`0x3ee6280`) and `Entry::or_default` (`0x4717c50`) out of line. The entry is built in a 0x28-byte stack enum (occupied tag word 0, vacant first word = `&indices`).
- The user value has a nested map at +0xa0. `credit_fee_extra` adds the amount to word 0 of the inner value, `credit_fee_secondary` to word 1, then also to a second two-level map at `self+0x138` (`0x3cd5840` / `0x3f171d0` / `0x3cd0da0` / `0x3f14f20`).
- `credit_fee_secondary` returns before the prologue when the amount is zero; `credit_fee_extra` has no such test.
- Every add is checked; on carry the code calls the report hook through GOT `0x64e4ea8` with `edi = 0` and a Location, then stores the saturated value. `credit_fee_secondary` uses Location `0x6487460` (file length 18, line 835, column 1; `l1/src/qtys/mod.rs` per `fees-credit-distribution-115`) twice. `credit_fee_extra` uses Location `0x6493948` (file length 23, line 682, column 1).
- The frame sizes (0x78 and 0x68) require one entry type of the second map to occupy 0x40 bytes and the inner entry used by `credit_fee_extra` to fit in 0x30 bytes.

### user_fee_state (0x3c18260)

- Signature shape: `rdi` = 0x78-byte return slot, `rsi` = `self`, `rdx` = pointer to a 20-byte user key.
- The key is first compared with two 20-byte constants: all `0xff` (rodata `0x453b70` supplies the 4-byte tail mask; the 16-byte head uses `pcmpeqd` all-ones) and all `0xfe` (`0x4543c0` head, `0x455bb0` tail). Either match returns an all-zero state (word `0x70` = 0).
- Otherwise it calls `IndexMap::get` (`0x4716f00`, same per-user map at `self+0xb0`; the callee has the indexmap 2.10 single-entry fast path comparing the key at entry `+0xe8`). If the entry is missing, or its byte at `+0` is zero, it returns `self+0x68..0x88` (32 bytes), zero at `+0x20`, tag 0 at `+0x68` and `1.0f64` (`0x3ff0000000000000`) at `+0x70`.
- If the byte at `+0` is non-zero it copies the 0x78-byte value at entry `+8`: 0x28 bytes held in two 16-byte vectors and one 8-byte `movq` (integer domain), a 0x40-byte payload in four `movups` registers loaded only when the 32-bit word at entry `+0x70` is non-zero, that 32-bit word, and an `f64` at `+0x78`.
- So the value starts with an `Option`-like byte tag and the state region `+0x28..+0x6c` is an `Option` whose `None` is a zero 32-bit niche at `+0x40`.

## Reproduction conditions (observations about the rebuild)

- With only the two credit functions in the crate, LLVM inlines `hash` and `find` into a single out-of-line `IndexMap::entry` and the bodies do not match. Adding three other readers of the same map (`get`, `get_mut`, `contains_key`) gives `hash` and `find` more than one caller, and the target shape is reproduced exactly. This is consistent with the original crate having many readers of the user map (`fees-ledger-maps-115`).
- indexmap 2.10.0 is required: its `VacantEntry { map: RefMut { indices, entries }, hash, key }` gives the four-word vacant layout seen at `rsp+0x20..0x4c`; the 2.5.0 `VacantEntry { map, hash, key }` does not.

- `user_fee_state` only matches when the state clones are not folded into whole-object copies by MIR GVN. The harness gets this with generic types (`FeeState<E>`, `Extra<Q>`, `Schedule<Q>`, `P2<Q>`), whose field clones stay unresolved in pre-monomorphisation MIR, plus an explicit `self.default_sched.clone()` on the default path (a plain copy gives a different 32-byte copy schedule). The `+0x20` word must be two 32-bit fields (a two-lane i32 vector `movq`); a `u64` puts it in a GPR. These are reproduction facts, not recovered type names.

## Inferences

- Names are inferred from the closure packet and the call graph, not from symbols.
- The amount parameter is a quantity newtype with a checked `AddAssign` that reports and saturates. The two different Locations suggest `credit_fee_extra` adds a different quantity type (a 23-byte path such as `l1/src/qtys/impl_wei.rs`) from `credit_fee_secondary`. The harness uses one type for both; this does not change the compared bytes.
- User and token keys are 20-byte values whose caller pointer is forwarded to the inner-map callee, which the harness reproduces with by-value 20-byte arguments.

## Gaps kept separate (not closed by this packet)

- **Call targets.** The 9 direct calls are masked. `IndexMap::hash`, `RawTable::find` and `Entry::or_default` are generic indexmap/hashbrown instantiations whose own bodies are not compared here. The six inner-map calls go to `SmallMap`/`BigMap` stand-ins (opaque, `inline(never)`) that are not the original types: `0x3cd7aa0` is a hybrid ordered map that converts at 32 entries, which is not reconstructed. The harness also maps two distinct target callees (`0x3f14bc0`, `0x3f14f20`) onto one merged body.
- **Data.** The Location structs (`0x6487460`, `0x6493948`) and their file strings are masked PC32 fields; their contents are not produced by the harness (it emits its own Location).
- **Report hook.** The GOT slot `0x64e4ea8` is masked; the hook body (`0x4524e40`, see `RE-010-node115-exchange-outcome-layout`) is a stand-in here.
- **user_fee_state types.** The harness payload (`8 x f64` + `NonZeroU32`), schedule (`4 x u64`) and `2 x u32` field are shape stand-ins; the target only fixes their sizes, copy domains and the zero niche. The two constant keys are not named; all-`0xff` and all-`0xfe` look like reserved system addresses (inference, not checked against other code).
- **Whole-ELF.** No link step, no relocation placement, no section layout claim. Only `.text` bytes and the three FDE row tables are compared.

## Verify

```sh
python3 research/work-items/RE-004-node115-fee-credit-identity/verify.py
python3 research/work-items/RE-004-node115-fee-credit-identity/verify.py --build
(cd research/work-items/RE-004-node115-fee-credit-identity && sha256sum -c MANIFEST.sha256)
```

The first command replays `bodies.bin` against the target: body and target digests, the relocation-qualified comparison and recorded metrics, the target field each relocation covers (call destinations, GOT slot, Location), 895 single-byte flips of unmasked bytes all detected, and every pairwise swapped body rejected. `--build` additionally rebuilds offline from the lock file, requires the fresh object to reproduce all three bodies and relocations, and compares the FDE row tables; it needs pyelftools 0.33, readelf and the cargo cache for the three locked crates.

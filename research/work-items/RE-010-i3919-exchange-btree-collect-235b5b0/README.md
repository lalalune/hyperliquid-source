# RE-010 exchange begin-block hook callee 0x235b5b0 (Vec from BTreeMap IntoIter)

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

| FDE | Bytes | Outside operands | Relocation operands |
| --- | ---: | ---: | ---: |
| 0x235b5b0..0x235b851 | 673 | 617 / 617 | 14 (56 bytes) |

The complete FDE matches outside its 14 relocation operands (relocation-qualified, not raw-equal).
Source: `probe/` (MIT, rustc 1.95.0, chrono 0.4.38 from `src/node115-base/vendor`, opt-level 3, overflow checks,
16 codegen units, thin LTO). The function is the generic instantiation
`Vec<([u8; 20], NaiveDateTime)>: FromIterator<btree_map::IntoIter<[u8; 20], NaiveDateTime>>`.
Every operand is bound in `bindings.json`: GOT slots by their `R_X86_64_RELATIVE` value and direct calls by
destination (`IntoIter::dying_next` 0x2441210, `RawVecInner::do_reserve_and_handle` 0x231e050,
`_Unwind_Resume` 0x63f0a50). The control set rejects all 673 single-bit byte flips, 6 changed GOT slot values
and 14 renamed source symbols. Two clean builds agree. Raw output: `offline.log`.

## Observations

* The only direct callers are 0x2dcf8b3 and 0x2dcfa75, both in FDE 0x2dcf770..0x2dcfb59. That hook is called at
  0x2bea088 from the begin-block body 0x2bdf8f0 (`src/exchange/src/begin_block.rs`). See
  [the cooldown packet](../RE-010-i3919-exchange-cooldown-max-fallback/) (`probe3/offline.log`).
* Hook 0x2dcf770 receives `exchange + 0x4100`, a pointer to an `Option<f64>` payload at `+0x3870`
  (taken when `+0x3868 == 1`) and the block time. Word 0 of the 32-byte object is a `VecDeque` capacity or the
  niche `0x8000000000000000`. The niche selects a `BTreeMap` (root, height, len at +8). The `VecDeque` arm calls
  retain (0x24c2af0). The map arm runs `ExtractIf::next` (0x239afd0) to the end. A map with fewer than 32 entries
  is collected into a vector by 0x235b5b0 and stored as `VecDeque` (cap, ptr, head 0, len).
* GOT slots 0x64df480 and 0x64df4a0 hold 0x6355830 and 0x635de30. The probe binds them to `_rjem_malloc` and
  `_rjem_sdallocx` through a stand-in global allocator that passes flags like tikv-jemallocator
  (0 for alignment up to 16 when not above the size). The jemalloc symbols stay unresolved in the probe.

## Inferences and unknowns

* The type, field and function names are inferred. So is the crate split for the allocator stand-in.
* The hook 0x2dcf770 itself is not matched. The probe `prune` / `Store::retain` shape is 694 bytes (0x2b6, `offline.log`)
  against 1,001. In the target the shrink tail is duplicated into both arms. 0x24c2af0 and 0x239afd0 are not
  matched either. Which named begin-block hook 0x2dcf770 is remains unknown.
* This adds one exchange window. Exchange identity stays open.

## Reproduce

```bash
python3 research/work-items/RE-010-i3919-exchange-btree-collect-235b5b0/verify.py
(cd research/work-items/RE-010-i3919-exchange-btree-collect-235b5b0 && sha256sum -c MANIFEST.sha256)
```

`verify` builds twice under `work/exchange115/btree-collect/` (offline, `cargo +1.95.0`). It needs the
vendored chrono and the toolchain only.

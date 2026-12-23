# RE-001 #3917 · drops of 112-byte error rows and an order status reply in node #115 (0x36d3e10, 0x36d5b50, 0x420ca80)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two complete #115 functions, 807 bytes, both relocation-qualified: every byte outside the bound operands equals
#115, and every single-byte flip and the omission of each operand is rejected (`offline.log`).
- 0x36d3e10 (320 B): `core::ptr::drop_in_place::<[Vec<Row>]>` where a row is 112 bytes and holds the node's shared
  error type (first commit of this packet).
- 0x36d5b50 (487 B, added later): drop glue of a rayon job result holding a `CollectResult` of such vectors,
  `drop_in_place::<JobResult<CollectResult<Vec<Row>>>>`. It inlines the same row loop and calls the row-vector
  drop 0x36cf2f0 on its unwind path. Tagged `dependency: rust-core` (drop glue of a rayon_core type).

| start | bytes | equal outside operands | operands |
|---|---:|---:|---|
| 0x36d5b50 | 487 | 447 | error drop 0x3d8d370 (twice), row-vector drop 0x36cf2f0 (unwind path), `_rjem_sdallocx` GOT 0x635de30 (four times), `_Unwind_Resume` PLT stub 0x63f0a50, `panic_in_cleanup` GOT 0x1680cab (twice) |
| 0x36d3e10 | 320 | 288 | error drop 0x3d8d370 (twice), row-vector drop 0x36cf2f0 (unwind path), `_rjem_sdallocx` GOT 0x635de30 (twice), `_Unwind_Resume` PLT stub 0x63f0a50, `panic_in_cleanup` GOT 0x1680cab (twice) |

## Source
`probe/` is the error model of `RE-005-node115-error-drop-glue` (same Cargo manifest and lock as
`RE-010-node115-error-drop-copies`, all crates from vendor directories in this repository) plus
`v::drop_vecs`, the slice drop of `Vec<Option<Error>>`. rustc 1.95.0, opt-level 3, overflow checks, ThinLTO,
`codegen-units = 16`, `CARGO_INCREMENTAL=0`, empty `CARGO_HOME`.

Changes against the RE-005 model:
- `E0` holds `[u64; 13]` instead of `[u64; 11]`. The RE-005 model error is 96 bytes; #115 strides rows by 0x70
  and RE-010 reads the error as 112 bytes. The error drop compiled from the changed model is still 842 bytes
  (it is compared by RE-010, not here).
- Module `j` holds stand-ins for rayon_core's `JobResult<T>` (`None`, `Ok(T)`, `Panic(Box<dyn Any + Send>)`) and
  rayon's `CollectResult<T>` (`start`, `total_len`, `initialized_len`; its `Drop` drops the initialized prefix),
  plus `drop_job` and a second build device `drop_errvec3`. The stand-ins copy rayon's field order; the real crates
  are not built here. The added module leaves the 0x36d3e10 body unchanged (same digest as the first commit).
- `drop_errvec` (drop of `Vec<Error>`) sits beside the slice drop. It is a build device, not a claim about the node:
  without a second user of the error drop in that codegen unit, the error drop is inlined into the row drop,
  the row drop stays out of line (a scratch build, not logged here).

## Observations, inferences, unknowns
- Observed: the loop tests `word [row] == 0x1a2` and calls the error drop 0x3d8d370 otherwise; 0x1a2 is one past
  the error's last tag (417). The row-vector drop 0x36cf2f0 is called only on the unwind path for the remaining
  vectors. All seven direct call sites (0x35c8ca5, 0x35c8cc7, 0x36580ef, 0x36580fa, 0x36dac59, 0x3713690,
  0x37136b8) are in rayon / rayon_core leads.
- Scratch builds (not logged here) with rustc 1.97.1 placed the same niche below the first tag instead of at 0x1a2,
  so the build must use `cargo +1.95.0`.
- Inferred: a row is `Option<Error>` or `Result<T, Error>` with a drop-free `T` of at most 104 bytes; both give
  the same code. The probe uses `Option<Error>`.
- Observed for 0x36d5b50: tag word 0 returns, 1 walks `initialized_len` (+0x18) vectors from `start` (+8),
  any other value calls the boxed panic payload's drop from its vtable and frees it with the alignment flags of
  `_rjem_sdallocx`. Its direct callers 0x35c5794, 0x35c57cc, 0x35c8cb4 and 0x371c1de are rayon leads; the owner
  table lists 0x36d5b50 as a rayon_core lead.
- Unknown: the row's real type and the first-party code that collects it through rayon. The window is registered
  under action-wire, like the error drop copies of RE-010, because the error type is shared by all components and
  the owner table has no owner for 0x36d3e10. This is a reasoned attribution, not a proved owner.

## Order status reply 0x420ca80 (added 2026-12-23)
- Result: module `r` of the probe compiles `reply` to 287 bytes equal to 0x420ca80 outside 5 relocation operands
  (267 bytes equal), and the operands bind to the error reply converter 0x46de430 (RE-010-i3912-action-reply-converters),
  the 842-byte error drop copy 0x42320d0 (twice, normal and cleanup path), the `_Unwind_Resume` stub and the
  `panic_in_cleanup` GOT slot (`offline.log`). The bodies of 0x36d3e10 and 0x36d5b50 are unchanged (same first 807
  bytes of `bodies.bin`).
- Observed: the function tests `word [r] == 0x1a2` (Ok of `Result<_, Error>`, the niche of the error tag). Ok: a tag
  byte at +8 with values 2 and 3 copied alone, 0 and 1 copying 17 bytes at +9 and a u64 at +0x20, value 0 also an f64
  (`movsd`) at +0x28 and a u64 at +0x30, into the same offsets minus 8 of the output with the same tag. Err: the 112-byte
  error is moved to the stack, the converter is called with the error, an output String slot and the first argument
  low byte, the error is dropped, and the output gets tag 4 with the String at +8. The error is read with `movaps`, so the
  input is 16-byte aligned.
- Inferred: `fn(flag: bool, r: Result<Status, Error>) -> Reply`, where `Reply` repeats the four `Status` variants and adds
  `Error(String)` as tag 4. The 17 bytes fit `Option<[u8; 16]>` (a client order id); the names Filled/Resting/cloid/oid/
  avg_px/sz are stand-ins chosen from that shape, not read from the node. The error model gets `repr(align(16))` for the
  `movaps` loads; its drop code and the two earlier functions do not change.
- Source shapes that did not match (scratch builds, not logged): `r.map_err(..)` over one shared status type (a 48-byte
  block move, 208 bytes); a `Result<Reply, String>` output with a `From` conversion (252 bytes, all fields loaded
  speculatively); a flat match over `Ok(Status::..)` patterns with the error arm inline (316 bytes); payload structs per
  variant (wrong layout). The nested `match` with the converter result bound before `Reply::Error` matched.
- Owner: the only caller 0x3d72280 is unregistered; the owner table lists 0x420ca80 as an action-wire lead
  (callers-first-party), and the converter is action-wire, so the window is registered under action-wire.

## Replay
- `python3 research/work-items/RE-001-i3917-error-row-slice-drop/verify.py` (committed body against #115)
- `python3 research/work-items/RE-001-i3917-error-row-slice-drop/verify.py --build` (compiles twice, requires the committed output)
- `python3 tools/run_tests.py --only tests/test_i3917_error_row_slice_drop_115.py`

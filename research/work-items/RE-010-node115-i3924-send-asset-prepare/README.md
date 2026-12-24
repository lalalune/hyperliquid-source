# RE-010 #3924 · AgentSendAsset preparation, three copies (3 × 1,074 B, relocation-qualified)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `action-dispatch`, issue #3924. This is static analysis only: the node file is read and never run.

## Result

The probe in `probe/` is built with rustc 1.95.0: ThinLTO, opt-level 3, overflow checks, codegen-units 16,
path-only dependencies, and no `registry+` entries in `probe/Cargo.lock`. It produces one 1,074-byte function,
`prepare_send_asset`. The default build gives the central and timed copies. `--cfg recording` gives the
recording copy. Each copy equals its complete #115 FDE in **1,030 of 1,030 bytes** outside its 11 four-byte
relocation operands (44 bytes). The unwind record is also equal: FDE range, CFA program, CIE, personality,
LSDA and type table, checked with `tools/unwind_compare_115.py`.

| Copy | FDE | Router family | Caller entry (registered elsewhere) |
| --- | --- | --- | --- |
| central | 0x2c36330..0x2c36762 | direct 0x2bdbaa0 | 0x2c33240 |
| timed | 0x557cfa0..0x557d3d2 | timed 0x55f99b0 | 0x5576c90 |
| recording | 0x557d3e0..0x557d812 | recording 0x55faa80 | 0x5576840 |

`verify.py` binds every operand to its linked destination. The offsets are the same in all three copies:

| Offset | Kind | Destination | Binding check |
| --- | --- | --- | --- |
| 0x3f, 0xa0 | GOT | 0x64e0b88 → 0x150d640 | address parser (`parse_address`); its error is dropped through its vtable, like `anyhow::Error` |
| 0x155 | GOT | 0x64e50f8 → 0x46dbba0 | token look-up `(name ptr, len, &state+0x90) -> Option<usize>` |
| 0x182 | GOT | 0x64e7b78 → 0x3c4a730 | amount `(out, &state+0x90, token, &String)` |
| 0x1ca, 0x20b | GOT | 0x64e5100 → 0x446ad60 | dex look-up `(out, &state+0x7c0, ptr, len)`; `"spot"` gives None |
| 0x2e4 | GOT | 0x64df480 → 0x6355830 | `_rjem_malloc` (inline jemalloc `String` clone) |
| 0x301 | GOT | 0x64df508 | `memcpy` (GLOB_DAT, dynamic symbol name checked) |
| 0x404 | GOT | 0x64df498 → 0x141e264 | `alloc::raw_vec::handle_error` |
| 0x428 | PLT | 0x63f0a50 | `_Unwind_Resume` |
| 0x42e | GOT | 0x64df4c0 → 0x1680cab | `core::panicking::panic_in_cleanup` |

Two builds of each configuration give the same body. For each copy:
- each of the 1,074 single-bit changes of the target body is rejected (1,030 instruction mismatches,
  44 linked-operand mismatches);
- a changed value in each of the 10 GOT slots is rejected;
- a renamed source symbol for each of the 11 operands is rejected;
- any unwind difference stops `verify.py`.

Three windows are registered in `research/byte-windows/action-dispatch-3924-dec24.json`. No window covered
these extents before. The callees get no credit.

## Observations (from the #115 bytes)

The preparation is called with `(out, state, &[&String; 6], &extra)`. The 88-byte extra value is moved
into the result. Offsets below are relative to the central copy; the other copies are identical apart from
the recording state offsets.

* **Text 5 (sender sub-account).** If its length is above 100, the result is error 0x158 (`ja`). Empty gives
  None. Otherwise the text is parsed as an address, and a parser error gives 0xbb.
* **Text 0 (destination).** Same length check, then parsed as an address (error 0xbb).
* **Text 3 (token name).** Length check (`cmp 0x65; jb`). If the byte at state+0x42ac is set, the result is
  0x108. Otherwise the token is looked up; a miss gives 0x107 with a jemalloc copy of the text. The 0x108 and
  0x107 stores share one block whose String words are undefined for 0x108.
* **Text 4 (amount).** Length check, then the amount call with `&state+0x90`, the token index and the String.
* **Texts 1 and 2 (source and destination dex).** Length check, then the dex look-up at state+0x7c0.
* **Errors.** Callee errors other than the `Ok` niche 0x1a2 are copied out whole (112 bytes). Every error
  stores 1 at out+0 and then drops the extra value by tail-jumping through its table+0x20 (`jmp rax` after
  the epilogue). The unwind path makes the same call before `_Unwind_Resume`.
* **Success.** out+0 = 0. The layout is the one the caller entries already read
  (`RE-010-node115-agent-send-asset-entries`): flag `Option<User>` at +0xa4, user at +0x90, extra at +0x38,
  dex results at +8/+0x18, token at +0x28, amount at +0x30.
* **Recording copy.** state+0x42ac becomes +0x4e1c and +0x7c0 becomes +0x1330. This is the known recording
  layout: one field between 0x90 and 0x7c0 is 0xb70 bytes longer.

## Source levers (inferences, found by scanning variants in ignored `work/sa/`)

* **`token_index` takes three arguments.** The node sets `rdx = state+0x90` right before the call and spills
  it for the amount call, and 0x46dbba0 saves `rdx` on entry. With a two-argument stand-in the pointer is
  recomputed later, and registers and stack slots shift by 81 instructions.
* **Look-up helper.** The disabled check and the look-up form one `token(s, text) -> Result<usize, Error>`
  helper. This shares the 0x107/0x108 store block. Written inline, the 0x108 tag gets its own store.
* **Tail call of the guard drop.** It needs internal linkage: a private function with a caller in the same
  unit, so the out pointer is not returned in `rax`. It also needs stand-in callees that do not capture their
  result slot: `black_box(Ok(..))` on the return value gives `captures(address)` on the sret argument, and
  TailCallElim then drops the `tail` marker.
* **Two length-check forms.** Texts 5, 0 and 3 use an early-return form (`if len > 100 { return Err }`).
  Texts 4, 1 and 2 use an if/else form (`if len <= 100 { Ok } else { Err }`). A single form for all six
  leaves 35 instruction differences in block order (scan in `work/sa/grid.py`).
* **`State` stand-in.** It is local to the main crate, so `--cfg recording` can lengthen the padding field.
  The callees live in the separate `sx` crate, which makes their calls go through the GOT.

## Limits

* All type, field and function names are inferred. `Error`, `Order`, `Guard`, `Meta`, `Dexes` and `State` are
  layout stand-ins; only the offsets, tags and call signatures above are evidence. The roles of the six texts
  (destination, source dex, destination dex, token, amount, sender sub-account) are inferred from the callees
  and the caller packet. They are not tied to field names.
* The two length-check spellings reproduce the code; the original source form is unknown.
* The `entry` caller in the probe exists only to keep the function internal; it is not a model of the node's
  caller entries.
* Twins: none beyond these three. Of the 15 #115 FDEs of exactly 1,074 bytes, only the central and timed
  copies equal the default body outside the 44 masked bytes, and only 0x557d3e0 equals the recording body
  (`offline.log`).
* No gate changes. The `action-dispatch` identity gate stays false.

## Reproduce

```sh
python3 -B research/work-items/RE-010-node115-i3924-send-asset-prepare/verify.py   # builds 2x2, checks, compares archives
python3 -m unittest tests.test_i3924_send_asset_prepare_115
(cd research/work-items/RE-010-node115-i3924-send-asset-prepare && sha256sum -c MANIFEST.sha256)
```

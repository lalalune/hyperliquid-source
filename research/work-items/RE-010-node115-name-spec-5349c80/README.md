RE-010 · Router-2 name spec handler 0x5349c80
=============================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked VAs. Static analysis only; no captured program ran.

Result: the complete FDE 0x5349c80..0x5349d8b (267 B), called from the
second timed router at 0x55fafc4, matches a rustc 1.95.0 rebuild of
`main.rs` **relocation-qualified**: 252/267 bytes are raw-equal and every
difference lies in the four declared relocation fields (16 B). One new
window is registered with the unplaced compiler body (`rebuilt.hex`) as
source; nothing from the target is written into it.

Observed behavior (from the bytes):

* It clones the String at `a+0` (`_rjem_malloc` and `memcpy` through GOT
  slots, `alloc::raw_vec::handle_error` through a GOT slot on a null
  pointer, dangling pointer 1 for length 0). There is no isize::MAX
  capacity-overflow branch.
* It builds a 40-byte value {String, `a+0x18` u64, `a+0x20` byte} on the
  stack and calls the same-crate function 0x55e7850 (`ex`, `user`, &value).
* `Result<(), ActionError>` (Ok niche 0x1a2) becomes `Ok(Success::Unit)`
  (tag 0xe) or the copied 128-byte error (tag 0xf) through one shared tag
  store (the `?` form).

| Field | Offset | Kind | Destination (decoded, not compared) |
| --- | --- | --- | --- |
| malloc | 0x33 | GOTPCREL | slot 0x64df480, RELATIVE 0x6355830 |
| memcpy | 0x4e | GOTPCREL | slot 0x64df508, GLOB_DAT memcpy (name checked) |
| put_spec | 0x90 | PLT32 | 0x55e7850 (FDE start) |
| handle_error | 0x107 | GOTPCREL | slot 0x64df498, RELATIVE 0x141e264 |

Source shape (inference): the copy is `String::with_capacity(a.name.len())`
plus `push_str(a.name.as_str())`, with the str taken before the
allocation. `String::len()` carries the `len <= capacity` assumption, which
removes the capacity-overflow branch. The negative control,
`with_capacity(s.len())` on the str length, keeps that branch (283 B, not
relocation-qualified). `a.name.clone()` is an out-of-line std call here,
and `to_owned`/`to_vec`/`to_string` keep the branch. The real source may
be an inlined `String::clone`; that is unknown. Names, field types and the
callee body are unknowns. The allocator is the inline tikv-jemallocator
0.6.0 model from the name-clone packet.

Replay
------

    python3 research/work-items/RE-010-node115-name-spec-5349c80/verify.py
    python3 research/work-items/RE-010-node115-name-spec-5349c80/verify.py --negative
    python3 -m unittest -v tests.test_action_dispatch_name_spec_115
    cd research/work-items/RE-010-node115-name-spec-5349c80; sha256sum -c MANIFEST.sha256

`--write` regenerates records.json and rebuilt.hex. offline.log records the
commands and outputs. No gate change.

Change types: non-ui

# RE-010 #3914: the decoded AgentTracker reaches exchange layout A at `+0x3af0`, and layout B at `+0x4660` through `0x548ce30`

- Component ID: `l1-shared` (issue #3914). This replaces the type-identity inference of
  `RE-010-node115-nonce-map-identity` ("the exchange-level placement is inferred ... not traced") with
  traced moves. It also corrects that packet's next question, which paired the sequence form `0x1f2c2fd` with
  layout B (`+0x4660`).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `7edef1012`. No reference source is used.
- Claim status: static observations of the target bytes. The paths are decoded by the shared
  `tools/x86_115.py` decoder, and the census and caller scans use capstone. Word moves are derived
  symbolically along stated paths. Nothing is executed.
- Scope included: the tracker paths in the Exchange `visit_map` `0x1d7f620`, the Exchange deserializer
  `0x1f2bd40` (map tail and sequence form), the AbciStateDe visitor `0x1f3d760` (both box sites), the builder
  `0x3c13610`, the materializer `0x3c2e860` and the upgrade `0x548ce30`. Thirteen exact FDE extents, the
  memcpy GLOB_DAT slot and four RELATIVE slots are checked.
- Scope excluded: execution; the tracker decoder `0x1ed1180` itself (see `RE-010-node115-nonce-map-identity`);
  the box hand-off from `0x1f3d760` through `0x1d74270` and `0x26a3610` to `0x2cc19ea` (cited from
  `RE-017-node115-local-json-hardfork-materialize`); the readers of the layout-A box after `0x2cc19f4`; and
  MessagePack monomorphs.

## Question

Is the AgentTracker that `0x1ed1180` decodes in the JSON Exchange record the value that the five admission
callers read at exchange `+0x3af0` (layout A) or `+0x4660` (layout B)? Which layout does the sequence form
`0x1f2c2fd` feed?

## Reproduce

```sh
python3 research/work-items/RE-010-node115-agent-tracker-restore-link/verify.py
```

`verify.py` checks the digest, FDE extents and slots. It walks eleven paths, takes the census, scans
callers, compares the results with its claims and with `facts.json`, and reruns the analysis under ten one-byte
patches. It takes about 9 s (capstone and numpy).

## Evidence

All addresses are VAs. Each path has every conditional branch given a stated outcome (`branches` in
`facts.json`). The 45 tracker words (0x168 bytes, five 0x48-byte maps) are followed one by one.

1. Map form (`0x1d7f620`, called only at `0x1f2be3b` in `0x1f2bd40`).
   - `0x1d81d5f` calls `0x1ed1180` with `rdi = rsp+0x1508`. If word 0 is not `0x8000000000000000`
     (`je 0x1d8745f` not taken), `0x1d81d64..0x1d81dba` moves all 45 words to `rsp+0x2de0`: memcpy of 0x158
     bytes to `+0x2df0`, then words 0 and 1.
   - At the end of the map, `cmp [rsp+0x2de0], r13` at `0x1d833cb` jumps to `0x1d85cc9` when the field is
     present. That code copies 0x168 bytes to `rsp+0x3fd0`. When the field is absent, the arm formats
     "missing field `agent_tracker`" (template `0x4325c4`, name `0x5d481f`, 13 bytes, `0x2e31fb0`) and
     returns Err (tag 2). The field is required in the map form. A second occurrence takes `jne 0x1d88bf0`
     at `0x1d804a0` to "duplicate field `agent_tracker`" (template `0x43351a`).
   - The success tail loads `r12 = [rsp+0x88]` (`0x1d9039f`) and copies `rsp+0x3fd0` to `r12+0x1fd0`
     (`0x1d90433`). The entry stores `rdi` there (`0x1d7f67c`), and that is the only 8-byte writer of
     `rsp+0x88`. None of its 13 four-byte reuses as a flag can reach `0x1d9039f`: each leads only to `ret`
     or `_Unwind_Resume`.
2. Exchange deserializer `0x1f2bd40` ("struct Exchange with 59 elements"). It dispatches `{` (`0x1f2bdfa`)
   to `visit_map` (output `rsp+0x3488`) and `[` (`0x1f2bdf1`) to its inline sequence form.
   - Map tail `0x1f2be40..0x1f2c1de`: two 0x27a8-byte copies, end_map `0x1d77b70`, then a 0x2798-byte copy
     from `rsp+0x3498` through `rsp+0xa9d0` to `rbx+0x10`. Words 0 and 1 go to `[rbx]` and `[rbx+8]`, and
     `rax = rbx`. So output `+0x1fd0` is `visit_map` output `+0x1fd0`.
   - Sequence form: `0x1f2c2fd` calls `0x1ed1180` for element 3. When the element is missing, the code
     reports `invalid_length(3)` (`0x1f2c2ef` -> `0x1f2c36d`, `mov edi, 3`, call `0x2cf1300` at `0x1f2c380`).
     The name run at `0x5d4807` is `locus`, `perp_dexs`, `spot_books`, `agent_tracker`. If word 0
     is not `rbp` (`0x8000000000000000` from `0x1f2c01b`/`0x1f2c035`; `rbp` is rewritten only at `0x1f2e5da`,
     after the save), the words go to `rsp+0x5c30` (`0x1f2c302..0x1f2c342`). The final assembly
     `0x1f2e5ca..0x1f2eed4` copies them to `rsp+0x5458` = `rsp+0x3488 + 0x1fd0` (`0x1f2e654`). It then joins
     the same tail through `0x1f2c0dd` (end_seq `0x1d77cf0`), and they reach `rbx+0x1fd0`.
   - `rbx` is set from `rdi` at `0x1f2bd72`. Its 35 later writers (`mov rbx, rax`, `0x1f2efd7..0x1f2f290`)
     lead only to `_Unwind_Resume`.
   - Both forms therefore produce the same 0x27a8-byte record, with the tracker at `+0x1fd0`. The sequence
     form is not a layout-B path.
3. AbciStateDe `0x1f3d760` calls `0x1f2bd40` at `0x1f3d9d6` (map) and `0x1f3dad8` (sequence), with
   `rdi = rsp+0x27d0`. Each Ok path allocates 0x27a8 bytes (`0x1f3da0b`, `0x1f3db1a`) and copies the record
   into the box, which holds the tracker at box `+0x1fd0`. The box then reaches `0x2cc19ea` (`rdi = r15`), as
   traced by `RE-017-node115-local-json-hardfork-materialize`.
4. Layout A. The builder `0x3c13610` (slot `0x64e73a0`; callers `0x2add95b`, `0x2cc19ea`, `0x3c135c2`,
   `0x5646ba2`) calls the materializer through slot `0x64e9630` (its only use, `0x3c13665`) with
   `rdi = rsp`, `rsi` = the box. It allocates 0x42c8 bytes, copies the frame into them and releases the
   0x27a8-byte box. The materializer `0x3c2e860` has no conditional branch before `0x3c2ec74`. It copies
   `rsi+0x1fd0` to `rdi+0x3af0`, 0x168 bytes (`0x3c2ec71`), as `RE-016-state-materialize-3c2e860-115` (copy 6)
   also lists. So layout-A box `+0x3af0` holds the 45 decoded words.
5. Layout B. `0x548ce30`, called only at `0x5a6c0aa` in `0x5a6bfb0`, copies A `+0x3af0` to `rsp+0x5d80`
   (`0x548d0a1`). It assembles the 0x4e38-byte image at `rsp+0x1720`, allocates 0x4e38 bytes (`0x548d834`),
   copies the image (`0x548d852`) and releases the 0x42c8-byte A box. B box `+0x4660` (= `0x5d80 - 0x1720`)
   receives the same 45 words. `0x4e38 - 0x42c8 = 0xb70` is the size of the value inserted at B `+0x7c0`
   (`RE-008-output-setter-state-115`). `0x4660 - 0x3af0 = 0xb70` matches the layout shift of the five
   callers and of the two serializers.

Census (`facts.json`, capstone linear sweeps of the whole functions). Every reference to the saved slots is
listed: 15 in `0x1d7f620` (`rsp+0x2de0..+0x2f48`, `rsp+0x3fd0..+0x4138`) and 6 in `0x1f2bd40`
(`rsp+0x5c30..+0x5d98`). The only stores are the niche initialisation, the saves and the copies above. The
remaining references are niche checks and drop calls `0x1daf500`. No drop can reach the copy that consumes
its slot (`0x1d85cc9`, `0x1d9041e`, `0x1f2e63f`), and each save does reach its consumer. Paths over-approximate
control flow: calls fall through and direct jumps are followed.

Controls (in `facts.json`): ten one-byte patches each break one hop. They patch the map save, the presence
copy and the `visit_map` field offset, the result suffix `rbx+0x10` (both forms), the sequence save, the
sequence field copy, the box copy source, the layout-A offset `+0x3af0`, the upgrade copy and the layout-B
image base.

## Results and limitations

- Traced: decoder `0x1ed1180` (map `0x1d81d5f`, sequence `0x1f2c2fd`) -> Exchange record `+0x1fd0` -> AbciStateDe
  box `+0x1fd0` -> (cited hand-off) -> layout-A box `+0x3af0`; and A `+0x3af0` -> B `+0x4660` in `0x548ce30`.
  Each hop covers all 45 words.
- Correction: `0x1f2c2fd` is the sequence form of the same Exchange record and leads to layout A, not B.
  Layout B comes only from `0x548ce30`, whose only direct caller `0x5a6bfb0` builds its A value with
  `0x55ea030`. Whether a JSON-restored A box is later passed to `0x548ce30` is not traced here.
- Assumptions: callees, including the decoder, end_map/end_seq and the allocator, return normally and write
  only through the pointers they receive. No path call receives a pointer into the tracked words. Landing pads
  never rejoin normal code. The allocator slot `0x64df480` (`0x6355830`) returns a fresh block. The
  five admission callers' `ctx` is a layout-A or layout-B exchange pointer; that is shown by offsets and the
  serializers, not traced from `0x2cc19f4`.
- No component gate is requested. All four `l1-shared` gates stay false.

Next question: recover the sequence-form `address_to_nonce_set` member in `0x1ed1180` (the call to
`0x1e2e860` at `0x1ed2a5b`, saved at `0x1ed1bec..0x1ed1c30`), and show which output words it reaches.

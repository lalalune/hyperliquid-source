# RE-008 / #3926 · Node #115 derive(Serialize) for consensus RoundJail (0x4ec8170) and OutMsgConcise (0x4ec9510), serde_json value Serializer

Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the
captured binary is read, never run. The harness binary is built, never run.

## Observations (verify.py and variants.py output in offline.log)

- 0x4ec8170..0x4ec8345 (469 B) and 0x4ec9510..0x4ec996c (1116 B) are complete .eh_frame FDEs.
  Both call serialize_map / SerializeStruct::end through GOT slots that resolve to the registered
  serde_json windows 0x5c558a0 and 0x5c55a00.
- 0x4ec8170 serializes a struct with the fields "round" (u64 at +0x10) and
  "round_to_jailed_validators" (at +0). Its serialize_field callee 0x5111560 reads (ptr, len) from
  the field and collects 32-byte elements, so the field is a 16-byte (pointer, length) slice owner.
  The model uses Box<[(u64, Vec<[u8; 20]>)]>. Only the size, offset and distinct callee are
  established, not the real element type.
- 0x4ec9510 switches over 9 variants through the jump table at 0x9180f8. The model enum
  OutMsgConcise was found in an earlier run. Its payload types are stand-ins: only their layout and
  per-variant callees are established.
- The cargo harness reproduces both functions: 413/413 and 904/904 non-relocation bytes are equal
  (14 and 53 relocation fields). Two builds give the same bodies and relocations. Every single-bit
  flip outside a relocation field fails.
- Every relocation field is decoded on both sides:
  - Calls and GOT slots map one-to-one: each harness callee has one #115 destination and the
    reverse holds. The serde_json, jemalloc, drop-glue and unwind destinations are the
    expected registered windows: serialize_map 0x5c558a0, end 0x5c55a00, sdallocx 0x635de30,
    drop_in_place<Value> 0x4e50b60, drop_in_place<SerializeMap> 0x4e51000, Map drop 0x4e4e020,
    panic_in_cleanup 0x1680cab, plus _Unwind_Resume through the PLT.
  - Field, type and variant names are compared byte-for-byte, with the length taken from the
    following mov edx / mov r9d.
  - The 9 jump-table entries give the same function offsets.
  - The two 16-byte loads of the empty IndexMap/RawTable template are compared too. Plain bytes
    are equal, and the relocated pointer slot points at the same 16 bytes (0xff x 16, the hashbrown
    empty control group).
  - The thread-local access Location is std/src/thread/local.rs:479:25 on both sides.

## What made it reproduce (controls in variants.py)

| Variant | 0x4ec8170 | 0x4ec9510 |
| --- | --- | --- |
| packet harness | 469 B, relocation-qualified | 1116 B, relocation-qualified |
| model crate at opt-level 3 | 351 B, not equal | 1090 B, not equal |
| system allocator instead of tikv-jemallocator | 465 B, not equal | 1091 B, not equal |
| hashbrown without inline-more | 469 B, relocation-qualified | 1116 B, relocation-qualified |

- The consensus model crate needs opt-level 2 while dependencies stay at opt-level 3
  ([profile.release.package.cons]). At opt-level 3 the pre-link inliner of the crate folds
  drop_in_place<Map<String, Value>> into drop_in_place<SerializeMap> (LLVM inline remark: cost 240
  against threshold 250). That leaves the SerializeMap drop too large to inline into the error path.
  The #115 code keeps the Map drop out of line and inlines the SerializeMap drop.
- The jemalloc global allocator is needed (sized sdallocx with flags in the drop paths).
- The hashbrown inline-more feature does not affect these two bodies. It is kept because the #115
  Map drop at 0x4e4e020 carries the raw/mod.rs:169:43 overflow check that earlier harnesses in this
  repo lacked.
- Inference, not proven: the node consensus crate is built at opt-level 2 or with an equivalent
  inline threshold. Other explanations that lower the cost/threshold ratio by the same amount are
  not excluded.

## Negative results

- The out-of-line Map drop of the harness (204 B) is not byte-equal to #115 0x4e4e020 (205 B): it
  differs in register choice and one zero-length branch. It is not claimed. 0x4e4e020 was already
  registered by another lane.
- The rest of the 0x4ec8xxx-0x4ec9xxx Serialize group (0x4ec8350, 0x4ec8580, 0x4ec87d0, 0x4ec9310,
  0x4ec9970, 0x4ec9b90, 0x4ec9dc0) is not part of this packet. The model has placeholder structs
  for some of them (S1..S6) that do not yet match.

## Result

2 new consensus windows, 1585 B, relocation-qualified (1317/1317 non-relocation bytes equal).
Neither window was registered before. tools/byte_window_overlaps.py printed nothing after
registration. No target bytes are written into the archived body: bodies.bin is the harness bodies
with relocation fields zeroed. Replay: python3 verify.py (needs rustc 1.95.0). Every crate is
repo-vendored. foldhash 0.2.0, which the serde_json preserve_order feature requires, is vendored
under harness/vendor (Zlib, MIT or Apache-2.0).

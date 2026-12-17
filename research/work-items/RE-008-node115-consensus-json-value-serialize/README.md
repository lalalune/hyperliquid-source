# RE-008 / #3926 · Node #115 derive(Serialize) for 8 consensus types, serde_json value Serializer (0x4ec8170..0x4ec9b90)

Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the
captured binary is read, never run. The harness binary is built, never run.

## Windows

| #115 FDE | Size | Type (field names from #115 .rodata) | Non-relocation bytes | Relocation fields |
| --- | ---: | --- | ---: | ---: |
| 0x4ec8170 | 469 | struct {round, round_to_jailed_validators} | 413/413 | 14 |
| 0x4ec9510 | 1116 | enum OutMsgConcise, 9 variants | 904/904 | 53 |
| 0x4ec8350 | 556 | struct {round, last_vote_round, last_commit_round, qc_round, jailed_validators} | 476/476 | 20 |
| 0x4ec8580 | 589 | struct {hardfork, round, certified_parent_round, committed_round, block_hash, signers} | 501/501 | 22 |
| 0x4ec87d0 | 527 | struct {round, high_qc_round, hardfork, validator_to_attested_round} | 455/455 | 18 |
| 0x4ec9310 | 504 | struct {prev_round, round, reason} | 440/440 | 16 |
| 0x4ec9970 | 530 | struct {validator, round, hardfork, high_qc_round} | 458/458 | 18 |
| 0x4ec9b90 | 559 | struct {round, time, txs, proof_len, txs_len} | 479/479 | 20 |
| Total | 4850 | | 4126/4126 | 181 |

## Observations (verify.py and variants.py output in offline.log)

- Each window is one complete .eh_frame FDE. All eight call serialize_map / SerializeStruct::end
  (or the struct-variant equivalents) through GOT slots. Those slots resolve to the registered
  serde_json windows 0x5c558a0 and 0x5c55a00.
- Field order is the serialization order (name strings in the body). Field offsets come from the
  serialize_field argument (rcx). The model types reproduce those offsets under rustc field
  reordering. Only size, alignment, niche and callee identity are established; the real field
  types are not. Two layout facts follow from it:
  - "hardfork" is a 16-byte, 8-aligned value with no niche. It sorts after the rounds when a
    niche-bearing field is present (0x4ec87d0) and first when none is (0x4ec9970). A bool-niche
    stand-in breaks 0x4ec87d0.
  - "time" (0x4ec9b90) is a 12-byte, 4-aligned value at +0x30.
- Every relocation field is decoded on both sides:
  - Calls and GOT slots: each #115 destination maps to exactly one harness function. Expected
    registered destinations are checked: serialize_map 0x5c558a0, end 0x5c55a00, sdallocx
    0x635de30, drop_in_place<Value> 0x4e50b60, drop_in_place<SerializeMap> 0x4e51000, Map drop
    0x4e4e020, panic_in_cleanup 0x1680cab, plus _Unwind_Resume through the PLT. The u64 field
    serializer 0x5113050 is shared by every round field in all eight bodies.
  - One harness function maps to two #115 destinations: 0x5113050 and 0x5110f70 (the proof_len
    and txs_len serializer). The verifier accepts this only because the two #115 functions are
    identical-code twins: same FDE length (442 B) and the same capstone listing, with every branch
    and RIP reference resolved. The harness merged its identical u64/usize instances into one.
  - Name strings are compared byte-for-byte, with the length taken from the following
    mov edx / mov r9d.
  - The 9 OutMsgConcise jump-table entries give the same function offsets.
  - The 16-byte loads of the empty IndexMap template are compared too: plain bytes are equal, and
    the relocated pointer slot points at the same 16 bytes (the hashbrown empty control group).
  - The thread-local access Location is std/src/thread/local.rs:479:25 on both sides.

## What made it reproduce (controls in variants.py)

| Variant | Bodies relocation-qualified |
| --- | ---: |
| packet harness | 8/8 |
| model crate at opt-level 3 | 0/8 (sizes 351, 1090, 438, 471, 409, 386, 412, 441) |
| system allocator instead of tikv-jemallocator | 0/8 (each body 4 B or 25 B short) |
| hashbrown without inline-more | 8/8 |

- The consensus model crate needs opt-level 2 while dependencies stay at opt-level 3
  ([profile.release.package.cons]). At opt-level 3 the pre-link inliner of the crate folds
  drop_in_place<Map<String, Value>> into drop_in_place<SerializeMap> (LLVM inline remark: cost 240
  against threshold 250). That leaves the SerializeMap drop too large to inline into the error path.
  The #115 code keeps the Map drop out of line and inlines the SerializeMap drop.
- The jemalloc global allocator is needed (sized sdallocx with flags in the drop paths).
- The hashbrown inline-more feature does not affect these bodies. It is kept because the #115 Map
  drop at 0x4e4e020 carries the raw/mod.rs:169:43 overflow check that earlier harnesses in this
  repo lacked.
- Inference, not proven: the node consensus crate is built at opt-level 2 or with an equivalent
  inline threshold. Other explanations that lower the cost/threshold ratio by the same amount are
  not excluded.

## Negative results and open items

- The out-of-line Map drop of the harness (204 B) is not byte-equal to #115 0x4e4e020 (205 B): it
  differs in register choice and one zero-length branch. It is not claimed. 0x4e4e020 was already
  registered by another lane.
- 0x4ec9dc0 (574 B: proposer, next_proposer, suspect, last_vote_round) is not included. It inlines
  map construction (RandomState TLS init) and calls field serializers in the 0x4fea000 region, so
  it is a different serializer path. 0x4ec89e0 (100 B) is not included either.

## Result

8 new consensus windows, 4850 B, relocation-qualified (4126/4126 non-relocation bytes equal). None
was registered before this packet. tools/byte_window_overlaps.py printed nothing after
registration. No target bytes are written into the archived body: bodies.bin is the harness bodies
with relocation fields zeroed. Replay: python3 verify.py (needs rustc 1.95.0 and capstone). Every
crate is repo-vendored. foldhash 0.2.0, which the serde_json preserve_order feature requires, is
vendored under harness/vendor (Zlib, MIT or Apache-2.0).

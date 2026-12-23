RE-001 node #115: drop glue of a validator L1 vote entry (part rust-core-p08)
============================================================================

Issue #11390. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison; nothing captured is executed.

**Result.** The complete `.eh_frame` FDE 0x5b25ff0 (270 bytes) equals one compiled
`core::ptr::drop_in_place::<Entry>` body outside its 6 relocation fields (249 bytes raw-equal; `offline.log`).
It is a new window; the start had no window on main when this packet was written.

| start | owner (owners.tsv) | window component |
|---|---|---|
| 0x5b25ff0 | unknown (its only caller, 0x5b4ae00, has no owner either) | foundation (`rust-core` dependency tag) |

Relocation fields (`records.json`):

- `_rjem_sdallocx` GOT slot, the B-tree drop 0x5242510 (cleanup path) and `_Unwind_Resume`: `equal`;
- `panic_in_cleanup` GOT slot: equal (resolved through the 1.95.0 libcore rlib);
- the call to 0x5b24a50, the `OutcomeDeployOperation` drop: `registered` (window `node115-alt-action-deserialize-5b24a50`).
  The probe's own drop of that type is 1,189 bytes against 1,061 in the node, so the callee is not reproduced here;
- the call to 0x51dc470, `IntoIter::dying_next`: `registered` (window `node115-w20-sysroot-mono-51dc470`). The
  probe's own instance has the same length but unrolls the leaf descent, so it is not reproduced here either.

Observations (from the node bytes)
---------------------------------

- The word at +0x20 decides the action arm: values above 0x800000000000000c give arm (word - 0x800000000000000d),
  everything else is arm 5, whose payload at +0x20 goes to 0x5b24a50. Arms 0, 2, 3 and 4 free a byte buffer
  (capacity +0x28, pointer +0x30); arm 1 and arms from 6 on own nothing. This is `ValidatorL1VoteAction`
  (D, Q, C, P, G, O, E) as decoded in src/action-dispatch/src/l1_vote.rs.
- After the action, a u64 tag at +0 guards a B-tree at +8 (root, height, length). It is emptied inline with
  `dying_next` 0x51dc470, which frees 0xe8-byte leaves and 0x148-byte internal nodes: 20-byte keys, no values.
  The cleanup path drops the remaining tree through 0x5242510.

Inferences
----------

- The action is the `ValidatorL1VoteAction` of src/node115-alt-trading-action-deserialize (used here as a path
  dependency), and the tree is a `BTreeSet<[u8; 20]>`: the 0xe8/0x148-byte node sizes fit 20-byte keys with no value.
- Rust drops fields in declaration order, so the action is declared before the set, as in `ValidatorL1VoteEntry`
  (src/info-api): `expire_time`, `action`, `votes`, `quorum_reached`. The two plain fields are not visible in the
  drop; `Entry` is a stand-in name and its plain fields are copied from that struct, not read from the node.

Build devices
-------------

- Cargo build, `tikv-jemallocator = "=0.6.0"`, ThinLTO, 16 codegen units, `CARGO_INCREMENTAL=0`.
- `main` takes the address of `drop_in_place::<OutcomeDeployOperation>` and drops it from two more functions, so it
  stays out of line as in the node, and a never-inlined `into_iter().collect()` of the set makes rustc inline
  `BTreeMap::drop` into the entry drop. Both are build devices, not claims about node callers. The negative results
  (893 bytes with no devices, 162 bytes with the first only) are at the end of `offline.log`.
- `tools/` is a copy of `RE-001-node115-p08-event-enum-drop/tools`.

Reproduce
---------

    bash research/work-items/RE-001-node115-p08-vote-entry-drop/build.sh SCRATCH
    python3 -B research/work-items/RE-001-node115-p08-vote-entry-drop/tools/packet.py research/work-items/RE-001-node115-p08-vote-entry-drop --rebuild --objects SCRATCH/objects
    python3 -B research/work-items/RE-001-node115-p08-vote-entry-drop/tools/packet.py research/work-items/RE-001-node115-p08-vote-entry-drop --check

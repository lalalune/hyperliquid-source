RE-001 node #115: drop glue of an 8-arm enum holding the vote-event Event (part rust-core-p08)
==============================================================================================

Issue #11390. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison; nothing captured is executed.

**Result.** Two complete `.eh_frame` FDEs, 0x51c15a0 and 0x5b1be90 (296 bytes each, 592 bytes), equal one compiled
`core::ptr::drop_in_place::<Entry>` body outside 12 relocation fields (552 bytes raw-equal; `offline.log`). Both
are new windows; neither start had a window on main when this packet was written.

| start | owner (owners.tsv) | window component | event drop it calls |
|---|---|---|---|
| 0x51c15a0 | unknown | foundation (`rust-core` dependency tag) | 0x51c1890 |
| 0x5b1be90 | lead bridge | bridge (`rust-core` dependency tag) | 0x5b1c630 |

Relocation fields, per window (`records.json`):

- the jump table (0x91d8c0 and 0x93d6a4, 7 entries): every entry lands at the same offset inside the node function as
  inside the compiled one (`equal`, checked by `tools/relnode.py`);
- four `_rjem_sdallocx` GOT fields: `equal`;
- the tail call to the event drop: `equal`. The probe's own `drop_in_place::<Event>` (363 bytes) equals the node
  bytes at 0x51c1890 and at 0x5b1c630 outside their relocation fields;
- the tail call to the B-tree drop at 0x5246190: `registered`. It lands on the registered window
  `node115-rsc-5246190`; the probe's own `BTreeMap` drop compiles to a different body (14 bytes differ), so this
  callee is not reproduced here.

Observations (from the node bytes)
---------------------------------

- The word at +0 decides the arm: a non-negative value is arm 3; otherwise the arm is the word XOR 2^63, and values
  above 6 fall to arm 7. Arms 0, 1, 2 and 6 return without freeing anything.
- Arm 3 frees a buffer of capacity * 20 bytes (capacity +0, pointer +8), then tail-calls the event drop on +0x18.
- Arm 4: if +8 is 2^63 it tail-calls 0x5246190 on +0x10; otherwise it frees capacity * 32 bytes (+8, +0x10).
- Arm 5: a vector at +8 of 72-byte rows; each row frees a byte buffer (capacity at row +0, pointer row +8); then the
  buffer of capacity * 72 bytes.
- Arm 7: frees a byte buffer (capacity +8, pointer +0x10).
- The callers of 0x5b1be90 are vector drops with 0xf8-byte elements (0x51b2a20, 0x51c4d20 and others), two values
  per element. 0x51c15a0 is called five times from 0x51ca4e0 (740 bytes, no window).

Inferences
----------

- The event type is the 176-byte `Event` of `RE-010-node115-vote-event-handlers` (copied into `src/main.rs`); its
  compiled drop equals both node event-drop copies, which supports that identification.
- Arm 4's map is a `BTreeMap` with 20-byte keys and `u64` values (320-byte leaves at 0x5246190). The vector arm must
  be larger than the map for rustc to use the capacity niche; `(Vec<[u8; 32]>, u64)` is the smallest such arm.
- `Entry`, `ListOrMap` and `Row72` are layout stand-ins named for this packet. The original type and arm names, and
  the plain fields of arms 0, 1, 2, 4 and 6, are unknown.

Build devices
-------------

- The body only matches in a cargo build with `tikv-jemallocator = "=0.6.0"`, ThinLTO and 16 codegen units, with the
  real `Event` and `BTreeMap` types. With opaque stand-in callees, rustc reloads the arm-5 buffer pointer after the
  element loop instead of keeping it in a register (`offline.log`, scratch builds).
- `main` takes the address of `drop_in_place::<Event>` and of the map drop as well, so that they stay out of line as
  in the node. Without them the event drop is inlined (598 bytes). This is a build device, not a claim about callers.
- `tools/` is a copy of `RE-001-node115-p08-small-drops/tools` with two changes: PC-relative jump-table entries are
  checked against the node table, and a `crate` key in `packet.json` names the probe crate.

Unknowns
--------

- Ownership of 0x51c15a0 is not established (owners.tsv: unknown). No gate is requested; the foundation and bridge
  `identity` gates stay false.

Reproduce
---------

```sh
P=research/work-items/RE-001-node115-p08-event-enum-drop
bash $P/build.sh SCRATCH
python3 -B $P/tools/packet.py $P --rebuild --objects SCRATCH/objects
python3 -B $P/tools/packet.py $P --check
```

The build needs rustc 1.95.0 and the cached crates of `Cargo.lock` (`--offline --locked`).

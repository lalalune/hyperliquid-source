# RE-005 · #3912 · Two-level L1Map membership test 0x37141b0

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and an independent Rust rebuild only; nothing is executed against the node.

0x37141b0..0x371438a (474 B, one complete #115 FDE) takes a receiver and a pointer to a
32-byte key and returns a bool. It reads a u64 from receiver+0x58, looks it up in an
L1Map keyed by u64 at receiver+0, and on a miss builds an error value with u16 tag 155
(0x9b), passes it to the error drop glue 0x36dae30 and returns false. On a hit it tests
membership of the key in the L1Map keyed by 32-byte arrays at the start of the found value.

Attribution: the receiver has the layout of the staking validator snapshot store described in
[staking-snapshot-members-115](../staking-snapshot-members-115/README.md) (epoch word at +0x58,
B-tree or ring of 0x38-byte epoch rows, 0x30-byte snapshot values, 0x68-byte key rows),
the same store read by the membership lookup 0x36c8430. The window is therefore registered
under component staking, not action-wire (inference from the equal layout; callers unknown).

**Result: the function matches the candidate byte-for-byte outside relocation fields**
(458/458 non-relocation bytes, 4 relocation fields; 460/474 bytes raw-equal). The CFI
rows are equal and neither side has an LSDA. One window is newly registered:
`node115-aw-l1map-contains-37141b0` (474 B). The extent was not registered before.

## Observations ([offline.log](offline.log), from [check.py](check.py))

* Normalized instruction sequences are equal (126/126), with equal relative jump targets.
* Relocation destinations, each resolved from the target bytes:
  * +0xbc PLT32 to 0x4551810 and +0xfd PLT32 to 0x4559a60: the two candidate
    VecDeque binary_search_by instances (283 B and 455 B) equal the target bytes there
    outside their relocations. Both extents are already registered by RE-001/RE-002.
  * +0x119 PLT32 to 0x36dae30: the candidate Error drop glue (842 B) equals the
    target outside relocations (already registered: `node115-aw-error-drop-36dae30`).
  * +0x14a GOTPCREL to 0x64dfb50, the memcmp GOT slot.
* Negative controls: with an error size of 0x70 or 0x80 (first variant payload of
  13 or 15 u64 words) the candidate is 473 B, not 474 B. Only 0x78 reproduces the
  0x98-byte frame with the error at rsp+0x20.

## Inferences

* Types: the outer map is the repo L1Map (copied unchanged from
  `src/node115-base/src/l1_map.rs`, sha256 recorded in the log). Outer rows are 56 B
  (u64 key plus a 48-byte value that starts with the inner L1Map); inner rows are
  104 B (32-byte key plus a 72-byte value). Only sizes and offsets are fixed by the
  match; the type and field names in [candidate/src/lib.rs](candidate/src/lib.rs) are placeholders.
* Source shape (see `l1_two_level_contains` in candidate/src/lib.rs): the outer get is
  turned into a Result with a lazily built error (ok_or_else), then mapped to the inner
  membership test and unwrapped with false. An eager ok_or built and dropped the error on
  the hit path too and did not match (scratch experiment, not logged). The inner
  small-map path is binary_search_by followed by is_ok, without a get bounds check.
* The error enum is the layout model of [RE-005-node115-error-drop-glue](../RE-005-node115-error-drop-glue/README.md)
  with its first variant widened to 14 u64 words, giving an error size of 0x78. The
  drop glue still matches with that size (checked above), so the size is consistent with both packets.

## Unknowns

* The real names of the receiver type, the map key (a u64 at +0x58) and the 72-byte inner value.
* Callers of 0x37141b0 are not identified here.
* What error variant 155 means.

~~~sh
python3 research/work-items/RE-005-node115-l1map-two-level-contains/check.py --control
python3 research/work-items/RE-005-node115-l1map-two-level-contains/check.py --write
~~~

The first command is the proof with the two size controls (its output is offline.log);
the second regenerates records.json and bodies.bin. Requires cargo +1.95.0 with the
crates in candidate/Cargo.lock available offline. New code is MIT.

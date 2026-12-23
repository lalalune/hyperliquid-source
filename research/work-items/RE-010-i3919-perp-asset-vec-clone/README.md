RE-010-i3919-perp-asset-vec-clone
=================================

Status: node 115 FDE 0x5b48bb0 (425 B) is relocation-qualified against a rebuilt body: 393 / 393 bytes equal
outside 8 relocation operands, two builds agree. The body is the Rust 1.95.0 generic
<Vec<Asset> as Clone>::clone for the 32-byte perp asset row cloned by the PerpMeta clone. One new window,
component assets, dependency rust-alloc (upstream generic, not first-party credit). Partial for the module.

Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (verify.py; raw output in offline.log)
--------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites | Window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x5b48bb0 | 425 | 393 / 393 | 8 | 0x564cf59 in node115-dcopy-564cf40, 0x5b45f0b in FDE 0x5b45e30 (unregistered) | node115-i3919-perp-asset-vec-clone-5b48bb0 (new) |

- Each 32-byte element is cloned as: byte at +29 read first, the string at +0 (cap, ptr, len) copied with malloc
  and memcpy (pointer 1 for an empty string), then the dword at +24 and the byte at +28.
- Operands bind to the GOT slots of handle_error (three), _rjem_malloc (two) and memcpy, to 0x5b26890 (the
  unwind guard drop of the partly built vector; registered as node115-w20-unattributed-b-5b26890) and to
  _Unwind_Resume 0x63f0a50. These are link-time destinations checked in the target, not bytes copied into the rebuild.
- Byte controls: each of the 425 linked bytes flipped is rejected (393 as instruction mismatch, 32 as linked
  operand); renaming any of the 8 source symbols is rejected.

Inferences
----------

- The element is the Asset row of RE-010-i3919-exchange-perp-meta-clone (perp.rs: u8, Coin(String),
  NonZeroU32, 3-state Mode enum). Declaring the fields in that order reproduces the layout (u8 at +29, Mode at +28)
  and the clone order; declaring them in other orders moves the two bytes or changes the frame (exploration only,
  not archived).
- 0x564cf40 is the registered differing-callee copy of the PerpMeta clone 0x2cd3b70 (component assets); its first
  call is this function, where 0x2cd3b70 calls the bounded-slice variant 0x23225a0 (360 B). So this is the plain
  Vec::clone instance of the same element, and the owner is assets like the rest of the PerpMeta clone.
- 0x5b26890 should be drop_in_place::<Vec<Asset>>; its current label (unattributed) is not changed here.

Unknowns
--------

- Field names (the probe names are hypotheses) and what 0x5b45e30 (10,271 B alloc clone) clones.

Reproduce
---------

    python3 research/work-items/RE-010-i3919-perp-asset-vec-clone/verify.py

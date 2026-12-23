RE-012 node 115 node-runtime message re-encode with the second Arc cleared, wave 25
===================================================================================

Target: Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the captured binary is read as data.

**Result:** one compiled body equals the complete node 115 FDE 0x4fba210..0x4fba2ee (222 bytes) outside its four-byte
relocation fields: 190 bytes lie outside those fields and none differ. The seven external destinations pair one-to-one
with those of the model and the LSDA call-site tables are equal (offline.log). The body is equal at 4, 5, 6, 8 and 16
codegen units and differs at 1 to 3 units, where the model inlines differently (sizes 98, 240, 97). The recorded build
uses 16 units.

| address | bytes | role | model function | component |
| --- | ---: | --- | --- | --- |
| 0x4fba210 | 222 | for the two-Arc variant, clones the first Arc into a copy with the optional second Arc set to None, encodes the copy and returns the bytes in a new Arc<Vec<u8>>; returns None for the one-Arc variant | nb::strip | node-runtime |

Observations (from the target bytes)
------------------------------------
- RDI points to a 16-byte message. Word 0 equal to zero returns a null pointer (None) at 0x4fba29a.
- Otherwise 0x4fba21d increments the strong count of the Arc in word 0 (overflow -> ud2 at 0x4fba2b5) and builds the
  16-byte local {that Arc, 0} at rsp+8.
- 0x4fba243 calls 0x5861530 (registered as the transport net_utils tcp write encode wrapper) with the return slot
  rsp+0x28, the local, EDX = 0 and ECX = 0. The 24-byte result is a Vec<u8> (the unwind path at 0x4fba2bc frees
  ptr +0x30 with capacity +0x28 and flags 0).
- 0x4fba248 stores 1, 1 at rsp+0x18 and rsp+0x20, so the ArcInner {strong, weak, Vec} is built on the stack and copied
  into the 40-byte jemalloc allocation (0x4fba25f) with two 16-byte and one 8-byte moves.
- 0x4fba28c calls 0x4f34aa0, the drop glue of the message: word 0 non-null drops that Arc (drop_slow 0x5a8d7c0, an
  ArcInner of 0x368 bytes) and then the optional Arc in word 1 (drop_slow 0x5a8b3e0); word 0 null drops the Arc in
  word 1 (drop_slow 0x5a8e7c0). The message is therefore a two-variant enum with a pointer niche in word 0.
- Only caller: GOT slot 0x64ebba0, called at 0x5a631a0 in fn 0x5a63100. That function references the
  node/src/connections.rs literal at 0x445db6 (line 0xa4) and, just before the call, encodes the same message
  through 0x5861530 and builds the same 40-byte Arc frame inline.

Model (model/, Rust 1.95.0, release, thin LTO, overflow checks, 16 codegen units, jemalloc)
-------------------------------------------------------------------------------------------
- up: an Enc trait and encode<E: Enc>(&E, bool, u32) -> Vec<u8>, an opaque stand-in for 0x5861530. Its body is not
  compared here.
- nb: Msg { Plain(Arc<Plain>), Full(Arc<Big>, Option<Arc<Vec<RowC>>>) }, a private generic helper
  frame<E>(&E) -> Arc<Vec<u8>> (Arc::new(encode(value, false, 0))), encode_msg (the caller-side use) and strip.
- Source fact that changes the bytes: the Arc frame is built in a separate generic helper that LLVM inlines. With
  Arc::new written directly in strip the model kept the Vec in registers across the allocation instead of building
  the ArcInner on the stack (observed while building the model; that variant is not part of this packet).

Inferences and unknowns
-----------------------
- Big, Plain and RowC are stand-ins (only their drop glue is reached, through out-of-line drop_slow calls). The
  variant names and the meaning of the second Arc are unknown; "strip" is a descriptive name.
- The fourth argument of 0x5861530 (ECX = 0) is unused in the visible part of that wrapper. It is modelled as a u32.
- Owner: the function is reached only from node/src/connections.rs code through the GOT, so it lies in another crate
  of the node workspace than its caller. It is registered under node-runtime like the wave 24 GOT-reached helper.

Reproduce
---------
    python3 -B verify.py --check                     (re-derive records.json from bodies.bin and the target)
    python3 -B verify.py --build /path/dir --check   (also compile the model at the recorded unit count)
    python3 -B verify.py --build /path/dir --survey  (all eight unit counts)

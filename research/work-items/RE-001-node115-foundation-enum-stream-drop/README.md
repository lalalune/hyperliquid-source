# RE-001 3906: drop of a struct with a niche-encoded enum and a tcp Stream at 0x2a95040 (211 B)

Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is never executed. Component node-runtime (owners.tsv: one first-party caller, 0x2adc8c5 inside
0x2ad7140, a node-runtime function). Claim: one window, equal outside its 8 relocation fields. Layout stand-in
types; no gate change.

## Reproduce

From the repository root on Linux x86-64 with rustc and Cargo 1.95.0 (offline vendored crates):

    d=research/work-items/RE-001-node115-foundation-enum-stream-drop
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    python3 "$d/verify.py" --build
    python3 "$d/verify.py"

The first command runs build.sh twice and compares with the committed census; the second checks the committed body
against 115 without building. build.sh builds the RE-008 sender packet for its tikv-jemallocator rlib (115 frees
through sized _rjem_sdallocx), then compiles main.rs with thin LTO, 4 codegen units and -Csave-temps. offline.log
holds the commands and outputs.

## Target observations (verify.py, census.json)

- 0x2a95040 to 0x2a95113 is one complete .eh_frame FDE of 211 bytes, called once, from 0x2adc8c5.
- The qword at +0x0 is tested with test/js: every value with the top bit set skips straight to the field at +0xa0.
  So +0x0 is a Vec capacity whose niche holds at least two dataless variants of the enclosing enum; otherwise it
  frees [+0x8] with size [+0x0] (a Vec<u8>).
- The qword at +0x18 is decoded as a niche tag with start 2^63 + 1: tag 0 frees two vectors of 72-byte elements
  (cap at +0x20 and +0x38, size cap * 0x48), the dataful variant is dropped by 0x2ac9060 on +0x18, and tag 2 frees
  a 0x1830-byte box at [+0x20]. 2^63 itself belongs to the dataful variant, whose first field is an Option over a
  capacity.
- The field at +0xa0 is dropped by 0x2ab9750 (tail jump; the landing pad calls it again). 0x2ab9750 is registered
  as node115-tokio-optional-stream-2ab9750, drop_in_place::<net_utils::tcp::asynchronous::Stream> by its label.
  All frees go through GOT slot 0x64df4a0 (0x635de30, sized free).

## Source and inference

main.rs: S is repr(C) { a: O, y: Y }; O = { Full(A), Empty, Gone }; A is repr(C) { v: Vec<u8>, e: E };
E = { Lists(Vec<[u64; 9]>, Vec<[u64; 9]>), Full(T), Boxed(Box<[u64; 0x306]>) }; T is repr(C) with an
Option<String> first; T and Y are stand-ins whose drops stay out of line (a second consumer each). Const assertions
check the sizes. Inference: the 115 type at +0x0 is an enum (or nested Option) with two or more dataless variants,
and +0xa0 is a net_utils tcp Stream. Unevidenced search note (scratch builds, not committed, no log): Option<A> at
+0x0 gives an equality test (neg/jo) instead of test/js, and Option<Option<A>> gives a signed range compare; only
an enum with two dataless variants gave the node instructions. Names and concrete types are not known.

## Comparison

verify.py requires an equal FDE length and equal bytes outside the relocation fields, records each PC32/PLT32 and
GOTPCREL field with the destination it decodes in 115 (GOT slots through .rela.dyn), and flips every byte outside
the fields as a control (179 of 179 rejected). Result: 211 bytes, 182 raw equal, 8 relocation fields. No unwind,
LSDA or callee identity claim.

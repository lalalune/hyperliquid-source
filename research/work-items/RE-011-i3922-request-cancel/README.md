# RE-011 · #3922 · Cancelling the inner HTTP request

Slice A, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One first-party FDE at **0x174f8e0..0x174fcc4**. The exchange destructor
jumps here from 0x174f4f0. The poll at 0x17480e0 calls this function at
0x174a397 and 0x174bcd0 and calls its timeout helper at 0x1749e7b and
0x174b706. The verifier decodes all five edges.

## Observations

The state byte at +0x250 selects cleanup for states 0 and 3. Other
states return. State 0 releases the map at +0, method at +0x58, map
at +0x20 and buffer at +0x40. The map iterators at 0x16f52a0 and
0x16f5650 read different 16-bit node lengths at +0x16a and +0x1c2.
The second loop also releases owned values. The shared exchange verifier
checks the length offsets in both compiled and target callees.

In state 3, the byte at +0x24a controls a nested cleanup.

- Value 0 checks a destructor through the vtable at +0x220 for data
  at +0x218. Size and alignment from that table govern deallocation.
- Value 3 calls 0x174f7f0 on +0x178 and clears +0x249.
- Common cleanup releases the buffer at +0x160, clears a word at
  +0x255, releases buffers at +0x108 and +0xf0 and clears a dword
  at +0x251.

## Offline replay

Use Python 3.11+, pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0 and
the cached locked dependencies of RE-011-i3922-forwarder-response-drops.

```sh
p=research/work-items/RE-011-i3922-request-cancel
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=4 python3 -B "$p/verify.py" --rebuild
```

The shared builder uses Rust 2021, -O, overflow checks, 16 codegen
units, ThinLTO and saved objects. It reads the unlinked section without
placing any operands. No executable is run. Of 996 bytes, 908 agree raw
and all 908 outside 22 four-byte relocation fields agree. Eight distinct
symbols map bijectively to eight destinations. There are no referenced
literals or jump tables. All nine LSDA call ranges and landing pads
agree at 0x19d1f0. See records.json for raw differences and masks.

Moving the allocator into the crate root produces a 916-byte destructor.
Removing one metadata word retains the extent and relocation offsets
but breaks 28 other bytes. Both runs in offline.log also reject a changed
opcode, truncation and swapped iterator bindings.

## Limits

The Rust model tests ownership, suspension and unwinding. The names of
maps and buffers are hypotheses. Opaque live fields, early returns and
a pending boxed future stand in for request construction and dispatch.
The concrete vtable, iterator implementations (958 bytes compiled versus
938 in #115), other helpers, exception actions and CFI are outside this
claim. The 15,486-byte poll and full component identity remain open.
New code is MIT.

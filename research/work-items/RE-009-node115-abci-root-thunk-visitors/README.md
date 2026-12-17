RE-009 #3923: root visitors behind tail jumps and direct calls
==============================================================

Target: Linux x86-64 hl-node #115,
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Component: abci (state root
visitors). Addresses are ELF VAs. Captured code was read, never run.

Question
--------

The root visitor packets (RE-002-node115-elf-root-maps, -lists, -sets, -shapes, -visitors) only compare
functions that a RELRO leaf descriptor names directly. Which visitors do they miss because a descriptor
method forwards to them?

Result
------

140 more complete FDEs match, 57,185 bytes. 52,831 bytes are equal before placement. Every difference
lies in the 4,448 bytes of relocation fields.

Only 60 of them, 2,661 bytes, are new windows: the 56 tail jumps and the four list or index visitors 0x22a00c0,
0x5aba6e0, 0x46a1590 and 0x46a50c0. The other 80 (54,524 bytes) were registered by others while this packet was
in review, and keep those windows: 65 by the root map and list waves RE-009-i3923-abci-root-maps-wave2-115 and
RE-009-i3923-abci-root-lists-wave2-115, which found the same gap independently, and 15 by the copy sweeps of
issue 11355. For those 80 this packet is a second, separately written check and earns no credit.

* 77 descriptor visit methods are a single 5-byte tail jump. For 56 of them the body behind the jump
  matches here or in a sibling packet. These 56 jumps and the bodies are the main part of this packet.
* 32 bodies are reached only by a direct call from another visit method, as a field whose visit was
  resolved at compile time.
* One body, 0x3c57ad0 (946 B), is named by a descriptor but was left open by the map packet: its values
  are the same u64 leaf as the length.

The code is the published map and list source of the sibling packets. rows.py only adds key, value and
item layouts: 17 maps, 12 vectors, one small-payload vector, 24 index variants. The layouts were read from the
size and alignment words of the target descriptors, so a match confirms them and does not predict them.

Checks
------

* The unmasked bytes of the whole function are equal, with equal length.
* Each leaf operand resolves to a descriptor with the size and alignment of the compiled vtable, equal
  types share one descriptor, different types do not.
* B-tree steps read the node offsets of the layout, helper calls reach helpers with the right child
  count, and imports resolve to the allocator and unwinder entries of earlier packets.
* Behind a tail jump, the receiver size and alignment of every parent descriptor equal the model.
  For the 32 bodies reached only by a call the receiver size is not checked: no descriptor names it.

Limits
------

* Six bodies fit two layouts with identical code (records.json lists both under "fits"): four options
  (0x22a10c0, 0x22a1de0, 0x4d3e770, 0x4d3eac0) and two indexes (0x46a1590, 0x46a50c0), where the body
  does not show whether 16 hasher bytes follow the table. The window uses the first.
* Leaf contents, type names and container names are the model of the sibling packets, not facts read here.
* Not matched: 21 bodies behind a tail jump (listed in offline.log, most of them are not root visitors),
  and the map-like 0x3c6aad0 (933 B) and index-like 0x46a3480 (653 B).
* No gate change. Landing pads are compared as code, LSDAs are not.

Reproduce from the repository root (the output directories must not exist)
-------------------------------------------------------------------------

    p=research/work-items/RE-009-node115-abci-root-thunk-visitors
    bash $p/build.sh work/thunk-a && bash $p/build.sh work/thunk-b
    python3 -B $p/replay.py work/thunk-a work/thunk-b
    python3 tools/run_tests.py --only tests/test_abci_root_thunk_visitors_115.py

rustc 1.95.0, Python 3.12.3, pyelftools 0.33, capstone 5.0.7. replay.py without builds checks the
retained bodies. --write with two builds regenerates records.json and bodies.bin.

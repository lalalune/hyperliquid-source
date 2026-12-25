# RE-001 #11362 · Borrowed FixedBytes dispatch and direct callers

Foundation dependency shared by action-wire and EVM. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b5628763c887c1b8f8a91b879f7238d72d8ed44a. This directory only.

## Evidence

The previous broadcaster-widths probe identifies one payload width.
The registered RE-011-node115-evm-block-writers extract identifies
Alloy FixedBytes<32> with a borrowed FallibleWriter. Here we resolve
its six fields and enumerate incoming E8/E9 rel32 transfers across
.text. Each hit must start a decoded instruction within a complete
.eh_frame FDE. ELF VAs and the source bytes are in offline.log.

* 0x21fde40 and 0x2232a20 have three and one calls in collection code.
  Header 0x22daf00 has four. Borrowed broadcaster 0x22ec540, destination
  call 0x22f2a20 and sealed block 0x2333f10 have one each. Fields
  0x233b3d0 and 0x233b840 tail jump. Labels are attribution leads.
* At 0x298c65b serializer byte +10 zero selects write_bin at 0x25e8220
  with length 32. Otherwise the writer prefixes 0x and tests feature
  bit 0x200 after a cached read or initialization. Both RELATIVE slots,
  the lowercase alphabet, SSSE3 helper and mask agree with the Vec
  sibling. Scalar or vector output reaches write_str 0x25e8750 with
  length 66. The two registered rmp helper labels cite different
  versions. No unique package revision inferred.
* Both return checks accept RAX=2 and store 2^63+4. Otherwise RAX
  and RDX go to +8 and +16 with tag 2^63. Six static branch cases
  cover 0, 1 and 2 across both edges.

## Comparison and reproduction

From root with Python 3.12, Capstone and pyelftools, static reads only

    p=research/work-items/RE-001-node115-function-owners/borrowed-fixed32-dispatch
    python3 -B "$p/replay.py" >work/f32.log && cmp work/f32.log "$p/offline.log"

One existing FDE [0x298c640,0x298c76b), 276/299 raw bytes, 299/299
after S-4-P at the listed six compiler relocations. Zero masks.
All 299 low-bit flips, six shifted destinations and the Vec write_str
substitution fail. No fresh build. make doctor and make verify passed.
make catalogue-check reports stale research/catalogue/components.json.

Controller can retain the Alloy owner and attach these 13 direct
references. No new range or gate. Indirect callers, runtime feature
state, helper internals and whole-program identity remain open.
Next distinguish the two field tails by their enclosing callers.

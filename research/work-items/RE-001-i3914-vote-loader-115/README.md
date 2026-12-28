# RE-001 #3914 · Unit-key tree loader reached from RawSignatureTracker

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c71167138e0. ELF virtual addresses, exclusive ends. Static checks only.

## Which component owns 0x1d13820?

The [L1 inventory](../RE-001-node115-l1-shared-binary-inventory/undecided.tsv)
left this 2,273-byte function undecided. [check.py](check.py) verifies
19 direct call sites at decoded instruction boundaries from its three
tracker roots. The two readers 0x17f5f80 and 0x1f48870 reach the
[unit-key builder](../RE-001-node115-wide-vote-builders-2d9a9f0/)
at 0x2d9a9f0. It calls 0x23a0e80, whose call at 0x23a0f52 enters
the loader. The [exchange vote method](../RE-001-i3914-exchange-vote-115/)
calls 0x2db0e70 at 0x28b134c, then 0x23b53b0 calls the loader at
0x23b5498. These paths establish relevance. Other indirect paths remain open.

The body itself is the Rust standard library's B-tree bulk insertion loop
over a deduplicating sorted iterator. It descends via +0xbc0, reads the
leaf length at +0xbba, appends 272-byte records and grows the tree at 11. The
unit key has no storage or comparison. The body contains the allocation
library's node checks, data moves and cleanup, with no first-party
comparison closure, field names or domain logic. Under
[R2](../RE-001-node115-ownership-rules/rules.md) the new comparison is
for **foundation / rust-alloc**. It does not increase first-party L1
coverage. The inventory snapshot and the global gate register are unchanged.

## Reconstruction and results

[main.rs](main.rs) adapts the [iterator drop probe](../RE-001-foundation-global-vote-iterator/)
using the [tally drop probe's sharing pattern](../RE-002-i11390-vote-tally-drops/).
It models a 240-byte optional global vote action followed by a 32-byte
hybrid map with 304-byte rows. The two inner maps have 32-byte and 20-byte
keys with unit values, inferred from the tracker. Only layout and cleanup
are constrained here. The other tree instantiations affect compiler
partitioning. None of those additional trees is claimed as a node type.

The previous 2,231-byte build combined the two map drops. The node
calls 0x24281b0 and 0x2428360 at 0x1d13b54 and 0x1d13b60. Sharing the
maps across additional iterator drops separated those calls. With three
codegen units and four extra integer trees the loader is still 2,249
bytes, retaining capacity across a deque drop. Adding the fifth tree
(u16 to u8) gives the target reload and the matching size. These are
fitted build options. The smaller build remains the control in build.sh.

* Two Rust 1.95.0 builds reproduce [the same unlinked body](bodies.bin),
  symbol, 49 compiler fields and [normalized unwind](frames.json).
  The [comparison](offline.log) covers 0x1d13820..0x1d14101. It gives
  2,089 raw equal bytes and **2,077 of 2,077** outside four bytes per
  PC32, PLT32 or GOTPCREL field. No other masks. All 2,077 single-bit
  controls on fixed bytes and a one-byte shift are rejected.
* The [operand records](records.json) give 36 equal fields. Another
  13 fields point to registered bodies at eight destinations. They
  remain gaps in this build. In particular one probe action drop maps
  to two different target bodies. No linked identity claim.
* The 68-byte CFA program, normalized CIE, personality and 153-byte
  exception table including 24 sites match. The CIE personality
  pointer is checked symbolically. The absolute FDE, CIE and exception
  table placements are excluded. The control differs in extent, CFA
  and exception table.

[Offline interpretation](replay.log) starts at the node loader with
an empty leaf and up to 65 open records (tag 134). Distinct empty
deques have synthetic allocation addresses and capacities. The last
record survives intact. Earlier buffers are freed in input order,
then the outer vector. The 19 cases check 366 releases including size
and allocator flags. Changing the multiplier at 0x1d13ad9 to 305
breaks the two-row case. The interpreter substitutes memcpy, memmove
and sized release. Nonempty nested maps, new internal nodes, nontrivial
actions and unwinding are outside this behavioral check.

## Reproduce

From the root with Rust 1.95.0, Capstone, pyelftools and the pinned ELF.
The post-ThinLTO objects are only read. Use a fresh output directory.

```sh
d=research/work-items/RE-001-i3914-vote-loader-115
t=research/work-items/RE-002-node115-deque-pair-vec-collect/tools/packet.py
out=$(mktemp -d work/vote-loader.XXXXXXXX)/build
bash "$d/build.sh" "$out"
python3 -B "$d/check.py" "$out" | cmp - "$d/replay.log"
python3 -B "$t" "$d" --rebuild --objects "$out/second" --check | cmp - "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The initial registry writer used the same packet tool with
`--write --objects "$out/first" --lib "$(rustc +1.95.0 --print target-libdir)"`.

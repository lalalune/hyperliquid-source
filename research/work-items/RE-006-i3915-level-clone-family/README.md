# RE-006 · #3915 · Can one level layout produce the clone and its callees?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `59a04bb89914a0303d93d2148b5d5be8b96fec93`. ELF VAs. Orderbook as
allocated. Original MIT work with the allocator, map and pair from
[the earlier holder harness](../RE-006-node115-orderbook-holder-clone-51f8a10/harness/main.rs).

The [previous comparison](../RE-006-node115-orderbook-holder-clone-51f8a10/README.md#operands)
matches the 334-byte clone outside its fields. Two callees differ in size.
A single build of [main.rs](main.rs) now gives both and the iterator
behind the drop. Neither a window nor a gate is added. These bodies already
have individual comparisons. The result here is their connection in one
Rust build, with the original root section unchanged.

| Target | Rust section | Prior size | New size | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x51f8a10 | copy_level | 334 | 334 | 305 | 302/302 |
| 0x522a880 | clone_subtree | 906 | 993 | 901 | 901/901 |
| 0x584e7a0 | ring clone | 920 | 920 | 884 | 876/876 |
| 0x58563d0 | queue clone | 1,196 | 1,196 | 1,166 | 1,156/1,156 |
| 0x51b20b0 | map drop | 43 | 171 | 164 | 163/163 |
| 0x51da3a0 | dying_next | outside the prior check | 938 | 906 | 906/906 |

## What distinguishes the layouts

An 8-byte key and 16-byte value have the same combined width as a 16-byte
key and 8-byte value. This matters to the ring. The tree keeps keys and
values apart. In the target subtree clone, `0x522a8e3` writes the parent
at +0xb0 and `0x522a96d` takes an 8-byte value at +0xb8 with stride 8.
The parent follows room for eleven 16-byte keys. The
[priority map removal](../RE-006-node115-order-unlink-level/README.md)
compares a u64 and a u32 in that key. This is consistent with the named
level's priority index in `src/node115-abci/src/state/named_checkpoint_typed/spot.rs`.

The candidate has three optional slot numbers at +0, +0x10 and +0x20, a
queue at +0x30, the ordered map at +0x50, and the summary pair at +0x70.
A queue entry has the key followed by three clock words. Compile-time
assertions check the offsets. `take_next` retains another consumer of the
same iterator specialization. This is a build choice, not a claim that a
function with that name existed in #115.

Changing only the key/value orientation in this probe produces a 985-byte
subtree instead of 993. Removing the reference to `take_next` produces a
43-byte drop instead of 171. Both control builds still give a 334-byte
outer function. The sizes here are from the controls, not the old harness.

## Evidence and limits

[verify.py](verify.py) starts with the compiler's `copy_level` symbol.
It follows PLT32 relocations at offsets 93, 109, 200 and 316, then the
drop's relocation at offset 151. Each must resolve by symbol within those
objects. A matching length elsewhere cannot substitute. It checks the
corresponding five E8 calls in the capture separately. Tests redirect each
masked edge to another real helper. All five must fail.

Both builds reproduce [bodies.bin](bodies.bin) and the 62 four-byte fields
in [records.json](records.json). No target operands are inserted.
The six unplaced bodies give **4,326/4,552 raw bytes and 4,304/4,304
outside fields**. The repository unwind comparator reports equality for
all six against the fresh objects. The replay checks canonical frame
digests. Other references, including allocator calls, remain outside
the five-edge check. No exact C-symbol, linked-image or type ownership
claim is made.

## Where the clone is called

[The state-copy study](../RE-001-i11362-w06-state-copy-owner/README.md)
binds the aggregate at 0x55ea030. [routes.py](routes.py) decodes its
40,220-byte FDE and uses the repository's instruction interpreter from
0x55ed66c until the first level clone returns. The starting assumptions
are RBX = synthetic state, RBP = memcpy, and an allocated scratch frame.
The earlier instructions at 0x55ed62b and 0x55ece5f reload the source
and the memcpy slot (0x64df508). The preceding state fields are outside
this slice. Only allocation and memcpy use host models.

| State vector | Book path | Tree leaf call | Ring call |
| --- | --- | --- | --- |
| +0x3ac0 perpetual DEXes | 0x55ed7b0 → 0x5b41380 | 0x523183f | 0x4fd1a81 |
| +0x3ad8 spot books | 0x55ed7c4 → 0x5b44140 | 0x521797f | 0x4fd2b71 |

These are the vector offsets in
[the checkpoint reader](../../../src/hl-node/src/checkpoint_root/perp_dexs.rs)
and [spot reader](../../../src/hl-node/src/checkpoint_root/spot_books.rs).
Each fixture has one populated half (+0xa8 or +0xc8), with the signed
price chosen according to [the level-key study](../RE-006-node115-level-key-sign/README.md).
The tree puts the value at the leaf base and its key at +0x588. The ring
puts the key first in a 136-byte row, with the value at +8. In both cases
the caller carries that key and passes the exact value pointer in RSI
to 0x51f8a10. This holds independently of whether the level's own map
at +0x50 is a tree or a wrapped ring.

[All 16 cases](routes.log) check first, last, cursor, summary, both
priority keys, slot numbers and the time order of the wrapped queue.
The outputs have separate backing storage. The source bytes stay unchanged.
Redirecting either state-vector load to the empty vector prevents the call.
Reading last in place of cursor or advancing the tree value load by eight
bytes changes the corresponding output. Each mutation is in memory only.

This gives direct evidence of a level-copy role in both book families.
It does not establish an exclusive owner, private field names, a complete
valid state or the rest of the aggregate copy. The slab and unrelated
state members are outside the interpreted prefix.

## Reproduction

Linux x86-64, Python 3.12.3, rustc 1.95.0 (59807616e). From the root use a
fresh output directory for the four offline builds. Five codegen units,
ThinLTO, optimization level 3, overflow checks enabled. The link command
is `true`. Neither the captured node nor any probe is executed.

```sh
p=research/work-items/RE-006-i3915-level-clone-family
python3 -B "$p/rebuild.py" work/level-clone-family
python3 -B "$p/verify.py"
python3 -B "$p/routes.py"
python3 -B tools/run_tests.py tests --only tests/test_level_clone_family_115.py tests/test_orderbook_holder_clone_51f8a10_115.py
sha256sum -c "$p/MANIFEST.sha256"
```

[Offline log](offline.log) records both builds and the controls.

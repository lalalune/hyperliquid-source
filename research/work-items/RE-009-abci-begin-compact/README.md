# RE-009 #3923 · Begin-block pruning across both deque slices

Component abci, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 48339de1eee13ce2dd46770cdd6cd688e84707ba and the
[tree arm](../RE-009-abci-begin-pairs/README.md).
Does a wrapped compact map hand both slices to the same worker?
Four dependency comparisons, no gate change.

## Evidence

ELF virtual addresses, exclusive ends. [census.json](census.json) contains
the FDE bounds, trace bytes, relocation fields, helper comparisons, frame
and exception records. At 0x54b8710 the begin-block step loads
`prune_book_empty_user_states` from 0x929e38. Its call at 0x54b87ff
reaches 0x5b35340, then visitor 0x5942dc0 and 0x5428fe0.
The test at 0x542900f branches on a null first pointer. Null reaches
0x5b3d8e0. Otherwise 0x542902e calls 0x5aabf80.

* At +0x36 the chain driver gets the current worker via FS offset
  -1160. The same displacement appears in the accessor 0x5bbd780.
  It calls 0x59dd7b0 at +0x78. The null and different-registry
  paths can reach 0x4f0b440 and 0x59ea2f0 instead. The LocalKey
  cell at 0x64b7070 points to 0x5a398a0. Empty list heads at
  +0x95 and +0x9f avoid the corresponding list splice.
* The join uses 0x565e5f0 twice as the queued execute address and
  calls 0x5447e40 for inline execution. The direct call operands
  in join, queued execute and inline job at +0x1d1, +0x84 and
  +0x7b all select 0x5b34860. Inline checks for a missing capture
  before entering it. The join's cleanup at +0x484 calls 0x5a3f5d0.
* The shared loop at 0x5b34860 scales the count by 112, biases
  the pointer by 104, ORs the words at 80 and 104, and skips a
  nonzero result. The key copy reads bytes 0 through 19. This
  agrees with the tree arm's predicate on the value at row +24.
  The value fields and the inferred account type remain unknown.

## Implementation and comparison

[compact.rs](compact.rs) uses one parallel iterator enum over
borrowed VecDeque and BTreeMap entries. The compact arm maps a
borrowed pair to two references. Both feed one filter_map consumer.
Two builds agree on complete STT_FUNC bodies in [bodies.bin](bodies.bin)
and evidence records. The driver uses four CGUs. The other three
comparisons use eight. The four-CGU join differs.

| FDE | Raw equal | Outside relocation and relaxation | Fields |
|---|---:|---:|---:|
| 0x5aabf80..0x5aac116 | 378/406 | 375/375 | 7 |
| 0x59dd7b0..0x59ddc59 | 1089/1193 | 1069/1069 | 31 |
| 0x5447e40..0x5447fe4 | 377/420 | 372/372 | 12 |
| 0x5a3f5d0..0x5a3f6fe | 290/302 | 286/286 | 4 |

Four-byte PC32, PLT32 and GOTPCREL fields have addend -4.
At driver +0x39 the comparator verifies GOTTPOFF initial-exec
to local-exec relaxation, including the three-byte instruction
change 4c8b35 to 49c7c6 preserving R14. Two TPOFF32 panic-count
fields check FS offsets -1120 and -1112. CFI and LSDA agree
after binding rust_eh_personality to 0x5cad7b0 where present.
The unmodified object bytes are the only registered sources.

One low bit flipped separately in each of 2321 bytes leaves 208
mask survivors. Another 23 substitutions use different destinations
from equal-length qualifying FDEs. All survive masking. Replaying
the observed destinations and TLS offsets rejects every mutation
and substitution. This checks consistency with recorded placement.
The six other qualifying FDEs receive no credit, including two
cleanup copies with identical destinations.

Changing the first tested word from index 7 to 6 or collecting to
a vector still qualifies the join, inline job and cleanup. Those
bodies cannot identify the predicate or final collection. The
Rayon job and sleep Locations and panic message agree. The two
crossbeam-deque Locations at join +0x3f8 and +0x416 differ
(87:30 versus 64:33 and 427:29 versus 407:29). Resize, steal,
worker accessor, queued execute and the slice loop differ in this
build. GOT destination identity, data layout, panic vtables and
linker placement remain open. Next compare the slice loop's
indirect Vec growth through 0x64e4d18 and recover 0x5428fe0.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12 and the
repository analysis dependencies. [verify.py](verify.py) uses the
locked offline [row-lists](../RE-009-abci-row-lists/README.md) build,
Rayon 1.10.0, rayon-core 1.12.1, tikv-jemallocator, rustc 1.95.0,
LLVM 22.1.2, edition 2024, opt-level 3, overflow checks, PIE,
staticlib, ThinLTO and saved objects. No probe or target runs.
See [offline.log](offline.log).

```sh
d=research/work-items/RE-009-abci-begin-compact
rustfmt +1.95.0 --edition 2024 --check "$d/compact.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/compact27-replay.log
cmp "$d/offline.log" work/compact27-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5aabf80 --stop-address=0x5aac116 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b34860 --stop-address=0x5b34c32 artifacts/node/115/hl-node
```

On a base without these windows use `bash "$d/register.sh"` and
`make catalogue` to register the four dependencies.

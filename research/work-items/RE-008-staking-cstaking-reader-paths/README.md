# RE-008 #3928 · CStaking sequence and error paths in one build

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. Can a single CStaking build retain the
[full cleanup comparison](../RE-008-staking-cstaking-drop-tree/) and
reproduce the two missing [Wei error constructors](../RE-008-staking-wei-reader/)?

## Observations

The two builds preserve the unplaced 6216 bytes of the StrRead
CStaking reader at 0x1e91e20, the 1498 bytes of the unequal Wei
candidate and all 77 placed destructor records including their
unwind information. Additional comparisons follow. Counts exclude
the previously measured caller and destructor tree.

| Extent | FDE | Raw equal | Fields | Comparison |
|---|---|---:|---:|---|
| [0x1d71840,0x1d718c5) | 0xce851c | 127/133 | 2 | placed |
| [0x1d75420,0x1d75486) | 0x10aec4c | 75/102 | 7 | placed |
| [0x1d77b20,0x1d77b67) | 0x10aecdc | 52/71 | 5 | placed |
| [0x1dbe700,0x1dbe82f) | 0xcec1b8 | 291/303 | 3 | masked |
| [0x1eb1650,0x1eb2643) | 0x10c390c | 3730/4083 | 95 | masked |

* The E8 at 0x1e927f1 selects 0x1d71840. At +0x1e it calls
  has_next_element, then +0x47 calls the inner tracker reader.
  On success it copies 56 bytes including three consecutive
  16-byte moves. The absent and error paths store different
  sentinel values. The name VoteTracker follows the Rust model.
  These bytes alone cannot distinguish other 56-byte layouts.
* The CStaking call at 0x1e91eac and the Wei calls at 0x26fd73e and
  0x26fdbc8 reach 0x1d75420. The call at 0x26fdb2d reaches
  0x1d77b20. For Wei the object sites are paired by symbol and
  order because the parent bodies have unequal lengths.
* Both constructors call position_of_index at 0x5c56920 and
  tail-jump through 0x64e0b08 to 0x5c54800. The first advances the
  index with an overflow check and caps it at the slice length.
  Both unwind through the same compiled ErrorCode drop symbol
  used in the CStaking Result path at 0x1daeb80.
* The overflow Location at 0x64c24e0 and Wei Location at 0x6437760
  both reference the 60-byte read.rs path at 0x4365e0. The line
  and column pairs agree at 580/59 and 570/9. The previous Wei
  build had 597/9 and two 207-byte constructors.

## Method and controls

The alternate harness uses a type alias for the tracker and the
repository's licensed serde_json 1.0.152 and memchr 2.8.2 pair,
following the [dependency probe](../RE-002-node115-json-read-positions-link/).
The original harness used a derived newtype, 1.0.154 and 2.8.3.
These changes together suffice. The result does not establish a
unique crate revision or a unique source type. Keep the other
features, walks, eleven codegen units and ThinLTO limit of 95.

The verifier follows the caller's object fields and the target's
E8 instructions. It checks the 14 four-byte fields of the first
three functions against the indicated destinations, including GOT
and Location checks. All 306 bytes agree after placement. Addresses
come from #115. For the last two functions the verifier excludes
only their 98 four-byte object fields. All five pass full FDE and
CIE placement and LSDA checks. Truncation, shifted start and opcode
corruption fail. Each displaced field admits a one-bit error under
its mask and rejects it after placement.

The two constructor addresses already have [dependency comparisons](../RE-002-node115-json-reader-error-copies-link/).
This is a consistency check across staking paths. No new registration,
no gate change. The 1544-byte Wei reader, CStaking map visitor,
nested reader call placements and dynamic cleanup remain open.

## Offline replay

From the repository root with rustc and cargo 1.95.0, Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. Use the Wei build directories
from the preceding packet or generate them as below. Use fresh
names. No final linking or execution.

~~~sh
p=research/work-items/RE-008-staking-cstaking-reader-paths
b=research/work-items/RE-008-staking-wei-reader/build.sh
bash "$b" j73
bash "$b" k73
bash "$p/build.sh" o73 work/json5/j73
bash "$p/build.sh" n73 work/json5/k73
python3 -B "$p/verify.py" work/json5/{o73,n73} >work/paths-replay.log
cmp "$p/offline.log" work/paths-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1d71840 --stop-address=0x1d718c5 artifacts/node/115/hl-node
~~~

Use --write to regenerate records.json.

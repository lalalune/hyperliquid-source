# RE-006 #3915 complete shared insert copy images

Orderbook Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1905e3cab670498df7d2e2dfd931566f764974d7.

## Reproduce

Run from repository root with Python assertions enabled
`bash research/work-items/RE-006-node115-shared-insert-return/insert-copy-image/run.sh`.
offline.log retains versions, source and fixture digests, FDEs, offsets,
ELF VA bytes and exit status with build root and trailing spaces removed.
Static interpretation only, synthetic memory, returning diagnostic and
copy hooks from journal-prefix. Only the reconstructed Rust runs natively.

## Evidence

The two owner FDEs at 0x5911890 and 0x5911b30 each call their insert
twice. Compare [0x58df360,0x58df528) and [0x58df790,0x58df958)
inside the logged FDEs. Frame bases are 0x440 and 0x450 below the
stack argument pair. Both construct a record at frame +0x40. The
stores at 0x58df49e and 0x58df8ce copy RCX even on a miss.

| Selection | Record word at 16 | Order word at 24 |
| --- | --- | --- |
| Carry tag other than one | Tag | Initial frame word at +0x20 |
| Index outside length | One | Same initial word |
| In bounds with full tag two | Index times 272 | Same initial word |
| Hit | Row word at 240 | Index |

On hits 0x58df3f8 and 0x58df828 overwrite the scratch word. Both
paths load it unconditionally at 0x58df51f and 0x58df94f. The copy
includes frame bytes from record offset 77 through stride minus one.

## Implementation and comparison

The logical projection excluded inactive words and suffix. Independent
prepare_copy_image in src/node115-priority-three/insert-return/src/journal.rs
accepts explicit synthetic scratch and record contents. Compare total,
all 272 order bytes and all 696 or 712 journal bytes without masks.
Each stride crosses five carry tags, four indices, four row tags, three
scratch patterns and two totals including overflow. Wrong stride rejects
without writes in Rust.

## Results and limitations

960/960 projections agreed. Each stride had 384 tag misses, 48 bounds
misses, 12 vacant probes and 36 hits. All 48 bit flips rejected, 15 tests
passed and two optimized Rust archives agreed. This gives no logical
meaning to inactive bytes and predicts no actual caller stack contents.
No compiled identity, registration or gate requested. Next trace repeated
inserts from one owner with carried frame contents and changed neighbors.

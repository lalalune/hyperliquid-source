# RE-006 #3915 repeated insert frame

Orderbook on Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6b7d68d08c7f0cd913a24068f20782d5cd715fdd.

## Reproduce

From the root run
`bash research/work-items/RE-006-node115-shared-insert-return/repeated-frame/run.sh`
with Python assertions enabled. See offline.log for Linux compiler, source,
lockfile and input hashes, tool versions, ELF VAs, file offsets, FDEs and
bytes. Build paths and trailing whitespace removed. Static interpreter
with returning diagnostic and copy hooks. Only independent Rust runs natively.

## Evidence

Owner calls at 0x59119d1 and 0x5911a3f and their second-book counterparts
select the logged FDEs [0x58df360,0x58df78b) and [0x58df790,0x58dfbbb).
In the first, after the journal copy, 0x58df561 selects append or reuse.
0x58df567..0x58df57a stages 272 order bytes at frame +64 on append.
Reuse copies directly to the slab at 0x58df63d. The same branch and
copies occur 0x430 higher in the second. The scratch word at +32 changes
on hits. The retained suffix has no inferred logical meaning.

## Implementation and comparison

Previously prepare_copy_image ended before the slab writes. InsertFrame
in src/node115-priority-three/insert-return/src/splice.rs retains both
regions and emits the pre-overwrite record. Four same-depth calls per
sequence cross zero through four vacancies, four probes, two counter
states and two frame patterns. Compare each return, scalar headers,
level, four rows, emitted record and retained regions without masking.
The initial harness mismatch at unused level byte 32 (zero vs 165)
was resolved by explicitly initializing both level and rows to zero.

## Results and limitations

640/640 calls agreed. In 192 the suffix differed from a fresh frame.
36 single-bit controls rejected, 16 tests passed and both optimized
archives agreed. No intervening stack writers, growth, unwinding,
compiled target comparison, registry or gate claim. Next connect the
owner cache and lookup paths to this transition.

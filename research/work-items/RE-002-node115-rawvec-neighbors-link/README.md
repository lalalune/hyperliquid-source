# RE-002 · RawVec growth and reserve callers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All [55 earlier windows](input-ids.txt) match without masks. This
covers 51 rust-alloc, two rust-std and two rust-core FDEs. No Wave 20
IDs are claimed. The [raw results](linked-comparison.json) preserve the
19,544 [linked bytes](linked-code.bin), source and target hashes, all
bindings, wrong predictions and control results.

| Prediction | FDEs | Equal before | Equal after |
|---|---:|---:|---:|
| Nearest matching compiler definition | 22 | 4,847 | 5,109 |
| Both flanks agree | 28 | 10,422 | 11,148 |
| One flank at least four times closer | 2 | 1,426 | 1,477 |
| One flank within 64 KiB | 3 | 1,728 | 1,810 |
| Total | 55 | 18,423 | 19,544 |

## Question and source evidence

Can separately matched reserve helpers and their callers predict the
missing destinations in these older ThinLTO objects? The [replay](rebuild.py)
uses the [original compiler inputs](../RE-002-node115-thinlto-import-link/)
and checks the complete unlinked section and RELA geometry for every ID.
The only fields are 190 GOTPCREL and 115 PLT32 operands with zero source
values and addend -4. The [allocator resolver](../RE-002-node115-vecdeque-growth-link/)
revalidates the jemalloc entries, unwind import and RawVec error handler.
Each named destination receives its own signed PC-relative displacement.

The 55 test FDEs are withheld from the search for helpers and witnesses.
Ten finish_grow compiler symbols link against named allocator imports.
Some produce the same machine code. The two do_reserve_and_handle sections
use handle_error and the closest whole matched definition of their named
finish_grow. Two complete 123-byte and 35 complete 142-byte instances match.
Eighteen test callers reference local finish_grow definitions and four
reference local reserve definitions. For each, use the closest whole
matching definition of that symbol. Tied nearest hits are rejected.

## External definitions and controls

The remaining 33 reserve symbols lack local definitions in the selected
compiler objects. Search within 65,536 bytes for an unmeasured FDE on
each side that contains a direct call to a fully linked reserve helper.
GNU objdump verifies the candidate instruction boundaries and full bytes
in [59 complete witness FDEs](../RE-002-node115-driftsort-main-placement/).
Require exactly one referenced helper per witness. Where the sides
disagree, require the nearer reference to be over four times closer.
All predictions precede the comparison to each withheld caller.

The simpler nearest 142-byte reserve hypothesis failed for 11 callers.
Their wrong hashes and full mismatch offsets are retained. Rebinding
each test caller to a different complete helper also fails in all 55 cases,
changing 217 bytes total. The rules describe this build and the selected
cohort. They do not establish the original concrete generic types or
the behavior of other builds. No credit is added for witness or helper
ranges. Other dependency windows, data and whole-node equivalence remain
open.

## Offline replay

```sh
p=research/work-items/RE-002-node115-rawvec-neighbors-link
python3 -B "$p/rebuild.py" --objects work/target
python3 -B -m unittest tests.test_thinlto_std_vendor_census_115 -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

The saved ThinLTO objects come from thinlto-surge and pr-merger-1-*
under work/target. A replay with `--overlay work/target/w20-unattributed-a`
and `--cc work/ubuntu-gcc13/bin/gcc` for the jemalloc wrapper reproduced
both outputs. No captured program ran. The Rust sections retain their
[copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).

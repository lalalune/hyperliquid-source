# RE-002 · Wave 20 VecDeque calls and RawVec specializations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The bounded question was whether a compiler-produced chain of helpers
and disjoint panic references can account for the remaining VecDeque
functions in the [Wave 20 census](../RE-002-node115-wave20-sysroot-mono-census/).
[Independent predictions](linked-comparison.json) match 33 complete
FDEs at all 3,812 bytes without masks.

| Placement | FDEs | Equal before | Equal after |
|---|---:|---:|---:|
| RawVec grow_one, nearest finish_grow | 29 | 2,744 | 2,900 |
| VecDeque grow, unique RawVec slot | 1 | 147 | 159 |
| VecDeque insert_mut, unique local calls | 3 | 679 | 753 |
| Independent total | 33 | 3,570 | 3,812 |
| Finite grow | 12 | 1,836 | 1,953 |
| Finite insert_mut | 113 | 28,273 | 30,717 |

## Method and scope

[Replay](rebuild.py) starts from the Wave 20 census of
`89c90ff4a905403e50b34e2b739516c263c65c4d`, retaining only IDs outside the
[prior mono comparison](../RE-002-node115-wave20-mono-link/). It excludes
the 13 members used as [growth witnesses](../RE-002-node115-vecdeque-growth-link/).
Remaining records must have an exact source symbol in the locked
16-codegen-unit Rust 1.95.0 ThinLTO harness. The compiler section,
digest and zero-valued fields with their offsets, kinds and addends
must match the original archive. Only the compiler-specified PC32,
PLT32 and GOTPCREL fields receive signed disp32 relocations.
The final comparison checks full unmasked bytes against a complete
target FDE and tests a wrong binding using the memcmp slot.

* Named jemalloc entries identify 37 complete finish_grow instances.
  Choosing the unique nearest one predicts all 29 measured direct calls.
  Their second reference uses the sysroot handle_error GOT binding.
* For each lower-level call the replay identifies complete matching
  helper FDEs first. It takes indirect addresses from their RELATIVE
  GOT entries. A direct wrap_copy candidate must match the complete
  linked section with memmove and lie in the next 1 MiB, a local
  ordering assumption. Repeated calls to the same symbol share one
  binding. This identifies one grow and three insert_mut functions
  before their final comparison.
* Each insert_mut also needs a bounds literal and a 24-byte Rust
  Location. The same static data exist at seven and five addresses,
  respectively. All disjoint [L1Map callers](../RE-002-node115-l1map-alloc-targets/)
  of the same family within 65,536 bytes must agree on both references,
  with at least two callers. The replay validates the compiler literal,
  file path, line 2431, column 9 and pointer relocation. None of these
  12 witnesses receives credit.

## Search, negative results and limitations

The [finite report](finite-comparison.json) retains 125 additional full
FDEs, 32,670 bytes after placement versus 30,109 before. Selecting a
binding required equality with the measured caller. There were 25,037
candidate combinations across successful rounds, at most 644 per
function. The strict first attempt failed for 15 insert_mut calls,
including three with no candidate. Their 4,754 initial trials and empty
sets are reproducible from the reported choices and trial-set hashes.

A separate [layout probe](layouts.rs) instantiates the same unmodified
VecDeque operations with primitive arrays of 20, 32, 48 and 56 bytes
at alignments 1, 2 and 4. The nested RawVec growth helper varies with
alignment. The expanded search admits a growth specialization only
with the same entire unlinked grow section and relocation geometry,
then checks every lower-level helper as before. It recovers the 15
missing calls. The [searched bytes](finite-code.bin) stay separate from
the [independently placed bytes](linked-code.bin). The wrong slot changes
87 independent and 272 finite bytes in total. A missing alternate
build now fails closed. An initial count assumption of 14 earlier
witnesses was corrected by intersecting the actual ID sets.

No original application type, complete generic specialization graph,
library identity or whole-node equivalence follows from these results.
The Rust sections retain the [copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).

## Offline replay

```sh
packet=research/work-items/RE-002-node115-wave20-deque-link
python3 -B "$packet/rebuild.py" --objects work/target/w20-sysroot-mono/verify
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p test_wave20_sysroot_mono_115.py -v
make verify catalogue-check
```

Omit `--objects` to compile both harnesses in temporary directories.
Use `--alternate` with the parent of a saved alternate cg16 tree to
reuse its outputs. No captured program was run.

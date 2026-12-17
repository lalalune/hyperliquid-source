# RE-002. Rust slice sort helpers for collection keys

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Rust probe](keys.rs) reproduces 27 complete .text FDEs with
18 distinct [unmodified compiler bodies](bodies.bin). Each selected
symbol spans its full executable section and has no relocation.
Comparisons use the complete body and SHA-256 without masks.

| rust-core helper | FDEs | Equal bytes |
| --- | ---: | ---: |
| insertion_sort_shift_left | 16 | 7,567 |
| median3_rec | 6 | 2,117 |
| sort4_stable | 5 | 3,180 |
| Total | 27 | 12,864 |

The [sysroot census](../RE-002-node115-sysroot-residual-census/)
provided key and value shapes from quicksort, small sort and
BTreeMap collection callers. The probe uses stable slice sorting
and derived ordering for the tagged key and triple. The inferred
layouts reproduce these generic helpers. Concrete node types and
the original source graph remain unknown.

The [replay](rebuild.py) checks 53 direct calls from 48 other FDEs
and 18 recursive calls. It verifies 20 of the outside calls against
the earlier census, checking the caller hash, extent and original
relocation for 18 sort sites and two BTreeMap collection sites.
The other 33 outside calls provide branch evidence only.

## Controls and exclusions

The [candidate archive](candidates.bin) preserves all 55 emitted
sections from four named helpers across one and four codegen units.
The [records](records.json) list the symbols, all exact FDEs, file
offsets and all 24 non-matching sections. Eleven four-unit recursive
median sections and one insertion wrapper have unresolved fields.
They receive no credit. The remaining controls include the unsigned
alternative to a signed comparison, which agrees in 166 of 169 bytes
at each of 0x4e64590 and 0x4e67470. All 102,912 single-bit changes
and 54 extent changes fail.

Nine addresses already have separate evidence and receive no new
credit. These include 0x53dd8e0 and 0x53e07e0 in the [sysroot sort
packet](../RE-002-node115-hashbrown-sysroot-sort-raw/). The other
seven include 0x4e69400 in [sort Wave 1](../RE-002-node115-sysroot-btree-sort-wave1/),
0x26cb640, 0x26cb6c0, 0x26d1de0, 0x26d2df0, 0x43755e0 and
0x53eb040. This result applies solely to the 27 recorded extents.

## Offline proof

The [log](offline.log) records two independent builds with rustc
1.95.0, pyelftools 0.33 and Capstone 5.0.7 on Linux x86-64.
No captured node or compiled probe is executed.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-sort-keys-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
mkdir -p work
for run in one two; do
    build=$(mktemp -d "$PWD/work/sort-keys-$run.XXXXXXXX")
    python3 -B "$d/rebuild.py" "$build"
done
```

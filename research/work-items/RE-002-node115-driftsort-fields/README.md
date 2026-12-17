# RE-002 · Rust stable-sort wrapper references

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Of the 464 [collections](../RE-002-node115-collections-monomorph-census/)
driftsort_main functions, measure 462. Reserve 0x16713c0 and 0x16714e0
as witnesses for the separate [clap](../RE-002-node115-clap-drift-roles-link/)
study. The earlier [main](../RE-002-node115-driftsort-main-placement/)
and [cleanup](../RE-002-node115-driftsort-cleanup-link/) searches admitted
trial solutions using the measured caller bytes. Those results and
their negative controls remain unchanged. No selected trial or
displacement from those reports is an input here.

| Placement | Equal bytes out of 127,125 |
| --- | ---: |
| Locked collections compiler output | 113,051 |
| Allocator, panic and unwind references | 124,686 |
| Plus predicted sort calls | 124,779 |

The [result](placed.bin) includes 15 exact functions totaling 4,164
bytes without masks. This leaves 447 partial functions with 703
unresolved PLT32 fields containing all 2,346 differing byte positions.
The [previous registry records](previous.json) retain the original
source buffers, offsets and relocations. They use the same external
storage as the [quicksort evidence](../RE-002-node115-quicksort-siblings/).

## How the comparisons work

1. Rebuild Rust 1.95.0 ThinLTO sections and check their original
   digests, names, complete FDE extents and relocation geometry.
   Recover jemalloc bindings with the [allocator analysis](../RE-002-node115-vecdeque-growth-link/).
   Verify the handle_error and panic_in_cleanup bindings against the
   sysroot sources. Resolve the unwind PLT separately.
2. Exclude all 464 wrappers while decoding 743 reciprocal drift and
   quicksort pairs. For each wrapper consider only source aliases with
   identical compiler bytes, relocation offsets, types, addends and
   roles. Look for their drift helpers with an independently known
   quicksort slot. Require a complete unmasked match of the helper.
   This step establishes candidate addresses and gives no new credit
   to those helpers.
3. Select the nearest eligible drift helper within the 16 MiB bound
   of the earlier study, breaking ties toward the lower address. Freeze
   the plans before checking the 462 wrappers. This is an exploratory
   hypothesis about the layout of this image. It is a poor general
   predictor. Of 391 predictions only 31 work, and 71 callers have no
   proposal. The [comparison](comparison.json) includes every choice,
   rejected address, differing position and [failed proposal](rejected.bin).
   All 360 failures revert to the compiler's unlinked field. Sixteen
   confirmed calls still have a separate cleanup gap.
4. Every resolved field begins with four zeros in the source. Compute
   the signed displacement from the chosen binding, field address and
   −4 addend. A shift by eight breaks each of the 2,949 placements.
   Every retained unresolved field has a real difference. This analysis
   does not establish generic type identity or full library equality.

## Offline replay

Use the collections build environment, Python 3.14, GNU objdump, GCC
and pyelftools. Pass a saved x86_64-unknown-linux-gnu/release/deps
directory to `--deps` or let the [replay](rebuild.py) run the locked
probe. No captured code ran.

```sh
p=research/work-items/RE-002-node115-driftsort-fields
mkdir -p work/driftsort
git show a1b5a7fa6fe3bae28f26d8de5babbd1464e5e7a9:research/byte-windows.json >work/driftsort/base.json
python3 -B "$p/rebuild.py" --registry work/driftsort/base.json
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

See the [first](replay-1.log) and [second](replay-2.log) offline
comparisons. Rust retains its [upstream notices](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).

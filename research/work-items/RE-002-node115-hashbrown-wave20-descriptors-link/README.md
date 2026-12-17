# RE-002. Wave 20 A visitors and Debug methods

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The four [records](linked-comparison.json) keep the original Wave 20 A
ownership. The impl-serde 0.4.0 visitors at 0x1511ba0 and 0x26f9ef0 have
the same compiler section. The core Debug methods at 0x2a8d4f0 and
0x2ea89b0 reference a bytecode description and integer formatters.
[Rebuild](rebuild.py) checks full compiler sections, relocation geometry,
complete FDEs, original counts and SHA-256 values. None of these records
had a collections-peer replacement.

The linker enumerates candidates before scoring a caller.

* Both visitors use a relative GOT slot at 0x64dfea8 for a registered
  rmp-serde any_num function at 0x14bae70. The function is a different
  specialization from the compiler reference. The error record has a
  pointer to all 27 bytes of `failed to fill whole buffer` and the same
  two scalar words. Both selected serde Expected tables match the entire
  compiler layout and compatible callback bodies.
* Debug references use exact compiler literal extents, including the
  separate four-byte and eight-byte cells in merged sections. Two PC32
  formatter fields select compiler-compatible functions at 0x1688d20 and
  0x1688d50.
* The bytecode formatter uses five 32-byte tables. The candidates require
  the entire raw header and exactly the compiler's RELATIVE pointer
  positions, each resolved to a native FDE. Compiler-compatible tables
  precede other layout matches. At offsets 51, 70 and 146, the complete
  method sets do not match available compiler bodies. The chosen tables
  at 0x644a8b0, 0x644a890 and 0x644a850 are layout matches only. They
  are adjacent to the stronger 0x644a870 and 0x644a830 results. No new
  coverage is claimed for any pointed-to function or data section.

There are 6,221 ordered alternatives across disjoint symbol groups.
The first assignment succeeds at 0x1511ba0. Three methods require
whole-body trials. Baselines, ordered candidates and losing score
digests are retained. The final assignment must equal each target FDE
in full and by SHA-256, with no normalization. The 34 references pass
and all 52 incorrect placements and 1,591 single-bit changes fail.

| Stage | Equal bytes out of 1,591 |
| --- | ---: |
| Original compiler sections and prior registry | 1,455 |
| Common references only | 1,511 |
| All fields placed | 1,591 |

## Offline replay

Use Linux x86-64, Rust 1.95.0 and Python 3.14 with pyelftools 0.33 and
Capstone 5.0.7. Use the pre-placement registry because the present registry
may already include these ranges. The [log](offline.log) records two
independent sets of compiler outputs. To rebuild from the Wave 20 A
harnesses, run the following in a new temporary directory per repetition.
Both harnesses use native release. No node or probe execution is involved.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-wave20-descriptors-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-descriptors.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
for h in hl_w17_conc zforks_w4_math_serde_rpc
do
  CARGO_TARGET_DIR="$tmp/$h" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
      --manifest-path "$p/harness/$h/Cargo.toml" --release --offline --locked
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```

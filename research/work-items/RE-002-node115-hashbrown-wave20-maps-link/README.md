# RE-002. Wave 20 A map operations and hex constants

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Scope

This packet places the 28 remaining partial map or const-hex candidates
from the [Wave 20 A census](../RE-001-node115-wave20-unattributed-a-census/)
in the pinned registry. The code covers nine hashbrown table accesses,
three equivalent-key comparisons, two BTreeMap insertions, six BTreeSet
result destructors, one IndexMap bucket destructor and seven copies of
the SSSE3 encoder. The original dependencies are retained with 19
vendored-crates, seven rust-core and two rust-alloc entries. Four
earlier collections-peer partial placements are reproduced together
with their source pointers and the rejected full trials.

## Placement evidence

The checker requires a full symbol, compiler section, matching census bytes,
all relocation kinds, offsets and addends, and the complete target FDE.
Duplicate compiler members must agree in bytes and relocation geometry.
No duplicate receives another window. The three seven-entry branch tables
at 0x45d760, 0x45d77c and 0x45d798 each resolve all compiler labels to
instruction starts in the corresponding 276-byte destructor. Their bases
are found by checking each complete table outside the caller. The
SSSE3 nibble mask and digit table and the hash map control bytes use
aligned 16-byte compiler records, including a PC32 addend of -5.
Whole merged constant sections may contain unrelated subsequent cells.

When a callee is unresolved by its object bytes alone, the candidates
come from FDE-checked registry entries of the specific vacant-entry,
dying iterator, I/O error or IndexMap family. The reserve_rehash pool
has 47 GOT slots. It requires the registered prologue, a 320–5,400 byte
FDE, at least two decoded pmovmskb instructions and calls to both
the independently bound malloc and sdallocx slots. These signatures
give finite alternatives without identifying the full helper bodies.

The [comparison](linked-comparison.json) retains the ordered domains,
first assignment, winning index and full score-sequence digests.
The solver tests 4,431 assignments of one symbol group at a time with
the remaining fields fixed. Disjoint fields make the bit distances
additive. It finally checks each entire linked image and SHA-256, with
no mask. Three placements have no choice and two more agree on the first
assignment. The other 23 require target selection among the supported
candidates. Exactness is bounded to the listed callers. Concrete generic
types, reserve implementation identity, CPU dispatch and full-module
equivalence remain open.

| Stage | Equal bytes out of 12,221 |
| --- | ---: |
| Original unlinked compiler sections | 11,505 |
| Prior registry | 11,569 |
| Common references only | 11,908 |
| All fields placed | 12,221 |

The replay checks 190 compiler references and rejects 279 wrong
destinations and 12,221 single-bit changes.

## Offline replay

Use Linux x86-64, Rust 1.95.0 and Python 3.14 with pyelftools 0.33 and
Capstone 5.0.7. Use the pre-placement registry because the present registry
may already include these ranges. The [log](offline.log) records two
independent sets of compiler outputs. To rebuild from the Wave 20 A
harnesses, run the following in a new temporary directory per repetition.
The explicit target applies to the RMP and ThinLTO harnesses. The other
harnesses here use native release. No node or probe execution is involved.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-wave20-maps-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-maps.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
for h in hl_w17_conc rmp_opaq rt_cli_regex_par_crypto thinlto_sv2 thinlto_w3_matrix thinlto_w3cs
do
  case "$h" in
    rmp_opaq|thinlto_*) set -- --target x86_64-unknown-linux-gnu ;;
    *) set -- ;;
  esac
  CARGO_TARGET_DIR="$tmp/$h" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
      --manifest-path "$p/harness/$h/Cargo.toml" --release --offline --locked "$@"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```

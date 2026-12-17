# RE-002. Wave 20 A owned-value cleanup and sort helpers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The exact site list in [rebuild.py](rebuild.py) bounds this replay to 112
[Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/) windows.
They cover 109 rust-core drop_in_place instances, two rust-core slice
sort helpers and one rust-alloc Arc::drop_slow specialization. The checker
reproduces all 34 prior collections-peer partials and the corresponding
rejected assignments. Their previous.json pointers resolve to the original
census entries. The other 78 start as unlinked compiler sections. The site list excludes
all eleven Wave 20 A entries assigned to the independent Tokio connect
cleanup packet.

Every selected compiler section must equal the original census bytes and
cover the entire symbol. Relocation kinds, addends, offsets and the
corresponding target FDEs are checked. For 33 entries several compiler
members emit the same section and relocation geometry. They contribute
only once per measured interval. For all 25 calls within this packet
the referenced compiler helper must have the same bytes and extent as
the destination's compiler section. Mangled names need not be unique
because monomorphizations may share a layout.

The four additional imported slots come directly from .rela.dyn
GLOB_DAT entries. The correct slot for close is 0x64dfe78, distinct
from its PLT relocation. OpenSSL slots are SSL_CTX_free at 0x64dfd88,
SSL_free at 0x64dfe68 and BIO_meth_free at 0x64dfe70. This establishes
caller linkage only. It cannot determine the original shared library
files or confirm the types of the dropped values.

Other alternatives use independently matched compiler helper bodies,
fixed imports and complete literal records. No neighboring FDE or
unrelated registry pool is used as a fallback. With all domains frozen
the [full-body solver](../RE-002-node115-hashbrown-collections-iterator-link/)
evaluates 134,582 group assignments, each scored across the caller.
The groups have disjoint fields. The final reconstruction must match
the entire caller by bytes and SHA-256 with no mask. Eighteen methods
have fixed assignments, 21 succeed with the first assignment and 73
require selection against the target. The [report](linked-comparison.json)
retains ordered candidates, baseline and score digests for replay.
It checks 977 fields and rejects 1,314 incorrect destinations and
31,507 single-bit changes.

| Stage | Equal bytes out of 31,507 |
| --- | ---: |
| Original compiler sections | 27,830 |
| Prior registry | 28,585 |
| Common references only | 30,372 |
| All fields placed | 31,507 |

## Offline replay

Use Linux x86-64, Rust 1.95.0 and Python 3.14 with pyelftools 0.33 and
Capstone 5.0.7. Use the pre-placement registry because the present registry
may already include these ranges. The [log](offline.log) records two
independent sets of compiler outputs. To rebuild from the Wave 20 A
harnesses, run the following in a new temporary directory per repetition.
The explicit target applies to the serialization and ThinLTO harnesses. The other
harnesses here use native release. No node or probe execution is involved.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-wave20-owned-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-owned.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
for h in hl_w17_conc rt_cli_regex_par_crypto ser_w14 thinlto_sv1 thinlto_sv2 thinlto_w2b thinlto_w3_matrix thinlto_w3_revm41 thinlto_w3cs w5_http_h2_tokio_rpc w6_h2_hyper_tokio_exact w6_http_h2_hyper_axum_deep w6_tokio_153
do
  case "$h" in
    ser_w14|rmp_opaq|thinlto_*) set -- --target x86_64-unknown-linux-gnu ;;
    *) set -- ;;
  esac
  CARGO_TARGET_DIR="$tmp/$h" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
      --manifest-path "$p/harness/$h/Cargo.toml" --release --offline --locked "$@"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```

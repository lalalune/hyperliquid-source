# RE-002. Wave 20 A destructor callers and external tables

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The site list in [rebuild.py](rebuild.py) covers 80 partial Wave 20 A
windows, excluding the prior Tokio connect placements. Of these, 78 belong
to rust-core, one to rust-alloc, and one to hyper 0.14.29. The latter is the
client builder at 0x15c86f0 whose pool creation reference uses the sole
registered Pool::new. Of the 78 rust-core rows, 77 are destructors and
one is a Debug implementation. The replay recovers all 35 intermediate
collections-peer source pointers, placed fields and rejected assignments.
The other 45 start as original Wave 20 A sections.

## Evidence

Every compiler member must cover the full FDE with the source bytes and
relocation geometry from the [census](../RE-001-node115-wave20-unattributed-a-census/).
Sixteen entries have equivalent additional compiler members. Only one
window per address is counted. The four-entry branch table at 0x15dd730's
caller and 20 seven-entry tables are located by matching all external
signed offsets to compiler instruction boundaries. For 0x24a7ad0 the
three constant references use complete aligned 16- and 8-byte cells
within compiler constant sections.

The bound alternatives are defined before comparing callers.

* PLT32 destruction helpers use verified registered drop_in_place or
  Drop::drop functions and the 3,954 screened FDEs from the pinned
  [drop-loop study](../RE-002-node115-wave20-drop-loop-link/). Its external
  neighborhood requires a decoded release or panic-cleanup slot. Measured
  entries may be used through their separate registry labels.
* Arc::drop_slow GOT calls use matching registered addresses and the
  [Arc study](../RE-002-node115-wave20-deque-cleanup-link/) slots. The
  latter require a weak-count decrement before a deallocation. Their
  complete FDEs, hashes and slot addresses are checked again.
* For each field the replay first tries the independent object and
  runtime bindings. It then appends the remaining addresses of the
  corresponding family in numeric order. The [report](linked-comparison.json)
  stores each shared family once, with per-symbol ordering, winner,
  baseline and complete score-sequence digest.

The solver evaluates 1,185,956 symbol assignments using full caller
bit distances over disjoint fields. Four first assignments succeed and
76 require target selection. Final verification compares every linked
byte and SHA-256 without masking. The 697 fields reject 1,029 wrong
destinations. All 19,032 single-bit mutations also fail.

There are 14 internal references. Eight have identical compiler helper
sections. For the six `layout_edges` the selected registered specialization
has a different compiler section. Both hashes are retained. These are
finite layout matches for the callers. They do not resolve the original
generic types, helper semantics, or all code in a dependency.

| Stage | Equal bytes out of 19,032 |
| --- | ---: |
| Original compiler sections | 16,542 |
| Prior registry | 17,480 |
| Common references only | 17,995 |
| All fields placed | 19,032 |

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
packet=research/work-items/RE-002-node115-hashbrown-wave20-teardown-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-teardown.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
for h in hl_w17_conc rmp_opaq rt_cli_regex_par_crypto thinlto_sv1 thinlto_sv2 thinlto_w2b thinlto_w3_matrix thinlto_w3cs w5_http_h2_tokio_rpc w6_h2_hyper_tokio_exact w6_http_h2_hyper_axum_deep w6_log4rs_chrono_hyper16 w7_tokio_tower_openssl_net zforks_w4_math_serde_rpc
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

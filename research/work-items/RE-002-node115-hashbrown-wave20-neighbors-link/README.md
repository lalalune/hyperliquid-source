# RE-002. Wave 20 A callers with nearby cleanup helpers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The site list in [rebuild.py](rebuild.py) covers 54 disjoint Wave 20 A
windows. They include 51 rust-core destructors, a Debug method,
driftsort_main and a ConnectConfiguration::connect specialization
from openssl 0.10.82. The checker requires whole symbols, census
sections and relocation tables, full target FDEs and SHA-256. It
reproduces the 22 previous collections-peer candidates from the
archived original fields, including the complete rejected trials.
The other 32 originate in the unplaced census. Eight entries have
duplicate compiler sections with identical geometry and no extra credit.

## Independent inputs

The 537 references include the following evidence.

* The pinned [foundation blocking study](../RE-001-node115-foundation-blocking/)
  independently binds the global panic counter at 0x6500090 via
  0x64dfe90 and RawMutex::lock_slow at 0x5bb59d0 via 0x64e01f8.
  Both relative slots and the separate syscall GLOB_DAT entry are checked.
* Two external tables at 0x468f84 and 0x47f1d8 must each satisfy six
  compiler label offsets and all instruction boundaries. A lowercase
  hexadecimal digit cell is checked independently of its adjacent uppercase
  table. The channel close and driftsort helpers use method-specific
  registry families.
* The previous [teardown evidence](../RE-002-node115-hashbrown-wave20-teardown-link/)
  describes the fixed drop and Arc alternatives. Further destruction
  candidates must be within 16 FDEs of a registered destruction routine.
  They exclude the measured sites and registered anchors. Each must have
  the first six compiler helper bytes, between half and twice its extent
  within 24–3,600 bytes, and a decoded edge to sdallocx, panic_in_cleanup,
  _Unwind_Resume or a registered destructor. The report preserves the
  first qualifying edge and the eligible list for each compiler helper.
  This is a layout screen. It cannot establish the type or exact identity
  of an external helper.
* Four references between the measured methods match the compiler
  helper bytes and extent. The two independent roots agree on every
  comparison file.

The [comparison](linked-comparison.json) stores ordered compiler options
followed by the numerically sorted set of remaining registered, screened
and neighboring candidates for each symbol. There were 1,418,800
whole-caller trials grouped by disjoint fields. Scores are additive.
Five methods have fixed inputs, one matches the initial assignment
and 48 need target selection. The solver retains baseline and losing
score digests and requires final byte equality and SHA-256 without
normalization. All 797 incorrect destinations and 12,962 single-bit changes fail.
The separate 0x16cf470 trial had tied scores with this screen and
is excluded. The results cover these callers only.

| Stage | Equal bytes out of 12,962 |
| --- | ---: |
| Original compiler sections | 11,072 |
| Prior registry | 11,608 |
| Common references only | 12,169 |
| All fields placed | 12,962 |

## Offline replay

Use Linux x86-64, Rust 1.95.0 and Python 3.14 with pyelftools 0.33 and
Capstone 5.0.7. Use the pre-placement registry because the present registry
may already include these ranges. The [log](offline.log) records two
independent sets of compiler outputs. To rebuild from the Wave 20 A
harnesses, run the following in a new temporary directory per repetition.
The explicit target applies to the ThinLTO harnesses. The other
harnesses here use native release. No node or probe execution is involved.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-wave20-neighbors-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-neighbors.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
for h in hl_w17_conc rt_cli_regex_par_crypto thinlto_sv1 thinlto_sv2 thinlto_w2b thinlto_w3_revm41 w5_http_h2_tokio_rpc w6_h2_hyper_tokio_exact w6_log4rs_chrono_hyper16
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

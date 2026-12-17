# RE-002. Wave 20 A transport cleanup callers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The 24 [sites](rebuild.py) are disjoint rust-core cleanup FDEs.
The checker reproduces original Wave 20 A code sections and every
relocation, verifies each FDE and SHA-256, and retains all 12 earlier
collections-peer partials, including the original rejected trials.
Six rows have duplicate compiler candidates of identical extent,
non-relocation bytes and relocation geometry.

## Binding evidence

The 289 references comprise 120 direct calls, 97 imports, 64 GOT
references, five literal fields and three jump tables. Each external
table at 0x468f9c, 0x47f1f0 and 0x60346c has six independent entries
covering the compiler labels on instruction boundaries. Complete literal
cells and actual dynamic import slots are checked independently.

The [comparison](linked-comparison.json) stores each compiler candidate
list, followed by numerically sorted nonduplicates from the applicable
family and helper pools. This includes the existing
[drop-loop](../RE-002-node115-wave20-drop-loop-link/) and
[Arc](../RE-002-node115-wave20-deque-cleanup-link/) witnesses.
The initial neighborhood screen uses a radius of 48 FDEs around a
registered drop, the first six bytes of a compiler helper or registered
cleanup, between one third and three times the compiler length within
24–3,600 bytes, and a decoded cleanup edge. A registry-only prologue
requires both panic_in_cleanup and unwind. The original opaque and EOF
screens also require ten prefix bytes and a factor of two in size.

The initial pass has nine misses, including the earlier tie at
0x16cf470. They are replayed and recorded. Additional drop candidates
must be within 64 FDEs of a registered h2, hyper, tokio_native_tls or
http drop. For the 574 anchors, 3,694 further FDEs of 24–3,600 bytes
have at least two distinct indicators among a registered destructor,
locked decrement, release, panic, unwind and close. At least one must
be a registered destructor edge or locked decrement. The EOF extension
uses six prefix bytes and the usual factor of three or eight prefix
bytes, a factor of two and at least three distinct ten-byte compiler
fragments outside relocations. Neither screen reads a measured caller
operand to propose a destination.

All 24 methods use whole-body trials. The solver evaluates 1,150,962
ordered alternatives over disjoint fields, records the initial assignment
and digests of every score vector, then requires joint byte and hash
equality without masks. All 427 wrong destinations and 6,417 one-bit
changes fail.

## Scope and negative evidence

The 78 extended transfers include differing cleanup specializations.
The internal call at 0x16f2f60 + 45 reaches 0x16f4580, whose registered
source is Request<RecvStream> cleanup. The compiler caller identifies
Request<Body>. The original attribution and both source hashes remain
in the comparison. Eight nominal RecvStream drop references in four callers resolve to
694-byte helpers. A separate compiler Body cleanup from the 0x2aa6410
object has 23 matching relocation positions, with six differing bytes
outside them at offsets 244–249. The [record](linked-comparison.json)
keeps that failed comparison for every placed 694-byte Body or
RecvStream reference. This packet establishes caller bytes only.
The original monomorphizations remain unproven.

| Stage | Equal bytes out of 6,417 |
| --- | ---: |
| Original compiler sections | 5,354 |
| Prior registry | 5,733 |
| Common references only | 5,954 |
| All fields placed | 6,417 |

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
packet=research/work-items/RE-002-node115-hashbrown-wave20-transport-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-transport.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
for h in hl_w17_conc thinlto_sv1 thinlto_sv2 thinlto_w2b w5_http_h2_tokio_rpc w6_h2_hyper_tokio_exact w6_log4rs_chrono_hyper16 w6_tokio_1531_deep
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

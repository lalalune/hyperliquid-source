# RE-002 · VecDeque and collection cleanup specializations

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [verifier](rebuild.py) checks 71 outstanding rsc5_nearfix_rq
callers, 44 rsc5_vecstr_a callers and 37 rsc_b_h4 callers from
the [residual census](../RE-002-node115-sysroot-residual-census/).
This includes 133 rust-core and 19 rust-alloc methods. The remaining
36 harness records were complete or assigned elsewhere.

## Distinct compiler symbols

The call from 0x5835a40 to 0x4fd9bf0 and both calls to 0x4fcf7b0
use generic symbols with the v0 segment `eMapAhj4_`. At these
destinations the original census retained `eMapAhj8_` variants
instead. The two pairs of compiler sections have identical bytes.
The verifier checks the symbol difference, complete section sizes
of 555 and 592 bytes, original compiler digests and all three
placements. The other 35 internal edges agree by symbol. The
two variants remain distinct source hypotheses.

## Comparison

The replay checks all 52 prior [import registrations](../RE-002-node115-sysroot-imports-link/)
and 100 [peer proposals](../RE-002-node115-sysroot-peer-relocations/),
including all earlier rejected bytes and mismatch indices.
It uses the [same candidate checks](../RE-002-node115-hashbrown-residual-sort-link/)
against compiler-compatible helpers, verified runtime slots and
source locations. The initial assignment matches two callers.
The other 150 are target-selected. The [report](linked-comparison.json)
retains the ordered choices, score digests and losing counts.
There are 2,971 complete caller scores accounting for 126,223 joint
combinations. The final check compares SHA-256 and unmasked bytes.

| Stage | Equal bytes out of 68,867 |
| --- | ---: |
| Fresh compiler sections | 65,172 |
| Previous registration | 67,644 |
| Common references only | 67,554 |
| Complete callers | 68,867 |

All 969 fields are placed. The verifier rejects 1,328 wrong
destinations and 68,867 one-bit changes. The original concrete
types and full link remain open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The [log](offline.log)
contains two runs from separate clean builds. No captured binary
or probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-residual-containers-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/rn.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-sysroot-residual-census
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for name in rsc5_nearfix_rq rsc5_vecstr_a rsc_b_h4; do
  CARGO_TARGET_DIR="$tmp/sites" cargo +1.95.0 build -j 2 --release --offline --locked \
      --target x86_64-unknown-linux-gnu --manifest-path "$p/harnesses/$name/Cargo.toml"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```

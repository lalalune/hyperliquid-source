# RE-002 · LRU cache using hashbrown 0.16.1

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The two LRU functions in the [hb16 harness](../RE-002-node115-indexmap-hashbrown-wave21-census/harness/hb16/)
reproduce the 302-byte peek at 0x24a61a0 and 362-byte destructor
at 0x24e7690. Their archived compiler bodies are unchanged in
the #8823 registry. Placing all 17 fields raises raw equality
from 596 to 664 of 664 bytes. Direct imports, hash helper and seed
references account for 636 equal bytes.

The peek uses the [foldhash seed](../RE-002-node115-hashbrown-seed-link/)
and the unique long-byte hash at 0x1770830. Each caller uses
the closest compatible source locations to an outside hashbrown
0.16.1 descriptor. Both measured functions are excluded when
finding those outside references.

The destructor loads a 32-byte empty table in two halves. The
compiler section has one absolute pointer to a vector of sixteen
0xff bytes. In the ELF, 62 candidate tables share a single control
vector. Both references use the candidate nearest the outside
source descriptor at 0x6431990. The predicted table at 0x6431848
matches both addends, −4 and +12.

The [report](linked-comparison.json) retains all 127 alternative
destinations. Every alternative, 17 shifts by eight and 664
individual bit mutations fail. Final comparison uses no mask.
These cache operations do not establish the full crate graph
or add helper coverage.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-lru-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/wave21-lru.XXXXXXXX")
git show 8ac839dff29b781b202f197b1ea51fc7bf0ed6f7:research/byte-windows.json > "$tmp/registry.json"
wave=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/harness/hb16/Cargo.toml" -p hl_w21_ihb_bin_hb16 \
    --target-dir "$tmp/hb16" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$wave" "$tmp"
```

The [offline log](offline.log) records both replays.

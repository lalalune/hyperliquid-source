# RE-002 · ThinLTO FoldHash references in two waves

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The SV2 callback and the Wave 3 Alloy callback plus rehash parent
have 1,326 matching bytes before linking. Replaying six earlier
external fields and four constant references yields exactly the
1,357 bytes already credited. The eight remaining fields bring
all three complete FDEs to 1,382 matching bytes, an increase of
25 bytes. All 18 shifted displacements, 24 false destinations and
1,382 single-bit changes are rejected.

The compiler objects both reference a 56-byte uninitialized
FoldHash seed. Two outside seed users confirm the slot. The
nearest compatible 127-byte array hash, in-place rehash and
cleanup targets agree. The nearest 171-byte hash at 0x5be5890
fails both callers. Place each of the four compatible targets
and compare the complete caller digests. Both select 0x5c394a0.
The parent also contains a previously linked address of the
128-byte callback at 0x5c073c0. That complete callback now
matches.

The [report](linked-comparison.json) preserves the earlier
substitutions and the four-way trials for each caller. The
selection uses the target digests. No helper outside the three
FDEs gains credit here. Exact build provenance and whole-binary
equivalence remain open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Use the two independent post-ThinLTO directories
from the [external slot replay](../RE-002-node115-thinlto-external-slots-link/README.md).
The comparison checks member SHA-256, symbol boundaries, complete
body bytes and all relocation tuples. It also re-encodes each earlier
placement from its symbol binding or constant address, verifying both
intermediate archives and the registry candidate separately.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-thinlto-foldhash-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d "$PWD/work/thin-tables.XXXXXXXX")
git show 9b3363f8f6ed3930cad6e40d37522b03d433671a:research/byte-windows.json > "$tmp/registry.json"
for root in work/target/thinlto-surge work/w4/clean59
do
    python3 -B "$packet/rebuild.py" "$tmp/registry.json" \
        "$root/x86_64-unknown-linux-gnu/release/deps"
done
```

The [offline log](offline.log) records both comparisons. No target or
probe executable ran.

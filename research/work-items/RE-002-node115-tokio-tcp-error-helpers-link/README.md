# RE-002 · TCP initialization and error helpers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x2ab3d30..0x2ab3d5e | 38 | 46 | 2 |
| 0x2b41590..0x2b415ca | 46 | 58 | 3 |
| 0x2b415d0..0x2b41603 | 43 | 51 | 2 |
| 0x2b7a0b0..0x2b7a140 | 112 | 144 | 8 |
| 0x2c7bc50..0x2c7bc69 | 21 | 25 | 1 |
| 0x47803a0..0x4780400 | 84 | 96 | 3 |
| 0x4780400..0x478042f | 35 | 47 | 3 |
| 0x4780840..0x47808a0 | 84 | 96 | 3 |
| 0x47808f0..0x478091f | 35 | 47 | 3 |
| 0x4783020..0x4783080 | 84 | 96 | 3 |
| 0x4783080..0x47830af | 35 | 47 | 3 |
| 0x47831e0..0x4783240 | 84 | 96 | 3 |
| 0x4783390..0x47833bf | 35 | 47 | 3 |
| 0x5a4c4c0..0x5a4c4ee | 39 | 46 | 2 |
| 0x5aa9050..0x5aa908a | 47 | 58 | 3 |
| 0x5ab25f0..0x5ab2680 | 116 | 144 | 8 |

The [replay](rebuild.py) starts with the original
[registry keys](../RE-012-node115-registry-keys/),
[greeting read](../RE-012-node115-async-greeting/) and
[gossip](../RE-012-node115-gossip-tcp-greeting/) compiler images.
The eight Once helpers also match the original bytes and
relocation tuples of their [sysroot census](../RE-002-node115-sysroot-residual-census/)
candidates. These are sixteen upgrades with no duplicate credit.
Before placement 938 positions matched. After 53 placements all
1,144 positions agree.

## Placement and limits

The two Once source locations have identical metadata at line
219, column 49. Two neighboring 75-byte helpers share the first
location, and two 102-byte helpers share the second. They also
agree on unwrap and poison slots. Proximity to the neighboring
functions selects the location for each measured helper.

Four 58-byte formatting functions identify two distinct pairs of
anyhow destinations. Other TCP readers confirm the display slot,
the client cleanup and the reader message. The unique format strings
come from [the typed reader](../../../src/net-utils/src/tcp/typed.rs).
The two DecodeError cleanups select recognized I/O error drops
by the client or listener role. Each formatter's role comes from
the corresponding model and the prior catalogue.

The [greeting enums](../../../src/net-utils/src/gossip/greeting.rs)
give two adjacent strings, Default and SplitClientBlocks, and a
four-byte Live label. The first of four matching string pairs is
assigned to the first group formatter by address order. Two other
functions confirm which Live address to use. The order and role
assignments are inferences. They do not establish a unique linked
build or credit any called helpers.

The [verifier](verify.py) checks the locations, instruction fields,
full FDE boundaries and linked bytes. It rejects 53 shifted operands,
159 alternative placements and 1,144 one-bit corruptions. No
comparison bytes are masked.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-tcp-error-helpers-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-012-node115-registry-keys/rebuilt.hex \
        research/work-items/RE-012-node115-registry-keys/records.json \
        research/work-items/RE-012-node115-gossip-tcp-greeting/rebuilt.hex \
        research/work-items/RE-012-node115-gossip-tcp-greeting/records.json \
        research/work-items/RE-012-node115-async-greeting/rebuilt.hex \
        research/work-items/RE-012-node115-async-greeting/records.json \
        research/work-items/RE-002-node115-sysroot-residual-census/bodies.bin \
        research/work-items/RE-002-node115-sysroot-residual-census/census.json | tar -x -C "$old"
    python3 -B "$p/rebuild.py" --registry "$old/windows.json" --input-root "$old"
done
python3 -B "$p/verify.py" --registry "$old/windows.json" --input-root "$old"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change type is non-UI. [Comparison](linked-comparison.json)
records all field destinations and control hashes.
[Offline log](offline.log) records both replays, hashes and
negative checks. No node execution or network activity was used.

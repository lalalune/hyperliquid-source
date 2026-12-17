# RE-002 · TCP formatting and related anyhow helpers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x14cbdd0..0x14cbe3e | 96 | 110 | 4 |
| 0x14cbe40..0x14cbe73 | 45 | 51 | 2 |
| 0x150d950..0x150d98a | 46 | 58 | 3 |
| 0x153dd10..0x153dd4a | 46 | 58 | 3 |
| 0x15b1300..0x15b133a | 46 | 58 | 3 |
| 0x16d4650..0x16d46be | 97 | 110 | 4 |
| 0x16d46c0..0x16d46f3 | 46 | 51 | 2 |
| 0x1742570..0x17425aa | 46 | 58 | 3 |
| 0x26e2a40..0x26e2a7a | 48 | 58 | 3 |
| 0x2a02000..0x2a0206e | 97 | 110 | 4 |
| 0x2a02070..0x2a020a3 | 45 | 51 | 2 |
| 0x2a02770..0x2a027aa | 46 | 58 | 3 |
| 0x2c98e60..0x2c98e8e | 38 | 46 | 2 |
| 0x2cd4190..0x2cd41ca | 46 | 58 | 3 |
| 0x2cd48d0..0x2cd4903 | 43 | 51 | 2 |
| 0x2ced620..0x2ced6b0 | 112 | 144 | 8 |
| 0x3915cf0..0x3915d2a | 48 | 58 | 3 |
| 0x43030c0..0x430312e | 96 | 110 | 4 |
| 0x4303130..0x4303163 | 46 | 51 | 2 |
| 0x43034f0..0x430352a | 46 | 58 | 3 |
| 0x47471c0..0x47471f3 | 46 | 51 | 2 |
| 0x474f660..0x474f693 | 43 | 51 | 2 |
| 0x4775b40..0x4775bae | 96 | 110 | 4 |
| 0x4775bb0..0x4775be3 | 45 | 51 | 2 |
| 0x4775f40..0x4775f7a | 46 | 58 | 3 |
| 0x4ece1f0..0x4ece223 | 45 | 51 | 2 |
| 0x4ece230..0x4ece29e | 97 | 110 | 4 |
| 0x5101070..0x51010aa | 46 | 58 | 3 |
| 0x57d1010..0x57d1029 | 21 | 25 | 1 |
| 0x581ea50..0x581ea83 | 43 | 51 | 2 |
| 0x5966e00..0x5966e3a | 47 | 58 | 3 |
| 0x5aa92e0..0x5aa9313 | 43 | 51 | 2 |
| 0x5ab5b50..0x5ab5be0 | 116 | 144 | 8 |

The [replay](rebuild.py) resolves eight previous compiler sections
(606 bytes) and 25 additional complete FDEs (1,670 bytes).
The original sections match 1,913 positions. All 2,276 bytes match
after 101 placements. The eight upgrades keep their original IDs,
compiler hashes, bounds and relocation tables.

Inputs include [gossip](../RE-012-node115-gossip-tcp-greeting/),
[async greeting](../RE-012-node115-async-greeting/),
[TCP client](../RE-012-node115-tcp-client/),
[IP configuration](../RE-012-node115-ip-config-file/),
[time errors](../RE-001-node115-foundation-time-errors/),
[record writer](../RE-001-node115-foundation-record-writer/),
[listing](../RE-001-node115-foundation-listing/) and
[checkpoint scan](../RE-009-node115-checkpoint-scan-errors/).

## Placement and limits

The three Debug formatter candidates use the remaining copies
of Default and SplitClientBlocks in ascending code and data order.
Two references in 0x156f110 predict the four-byte Live string.
The DecodeError and TCP reader placements use the nearest
registered error family, the unique length-prefixed reader error
message, display slot and nearby formatter and cleanup roles.

Each of six longer anyhow message functions has a shorter partner
within 112 bytes. The 58-byte formatters use the nearest such pair.
The two additional short message functions share an allocation
helper. A search outside all 33 measured bodies finds eight
167-byte allocation helpers and seven 169- or 171-byte helpers
by their allocation, error, unwind and panic targets. The nearer
eligible destination supplies each direct call.

The compiler sections are layout witnesses. The evidence cannot
identify unique source types, versions, owners or a whole-program
build. The order and proximity rules are placement inferences.
The [verifier](verify.py) checks every external placement and
FDE boundary independently, rejects 101 shifted fields, 536
alternative bindings and 2,276 single-bit corruptions. No final
comparison positions are masked.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-tcp-formatting-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-012-node115-gossip-tcp-greeting/rebuilt.hex \
        research/work-items/RE-012-node115-gossip-tcp-greeting/records.json \
        research/work-items/RE-012-node115-async-greeting/rebuilt.hex \
        research/work-items/RE-012-node115-async-greeting/records.json \
        research/work-items/RE-012-node115-tcp-client/rebuilt.hex \
        research/work-items/RE-012-node115-tcp-client/records.json \
        research/work-items/RE-001-node115-foundation-time-errors/rebuilt.hex \
        research/work-items/RE-001-node115-foundation-time-errors/records.json \
        research/work-items/RE-001-node115-foundation-record-writer/rebuilt.hex \
        research/work-items/RE-001-node115-foundation-record-writer/records.json \
        research/work-items/RE-009-node115-checkpoint-scan-errors/rebuilt.hex \
        research/work-items/RE-009-node115-checkpoint-scan-errors/records.json \
        research/work-items/RE-001-node115-foundation-listing/rebuilt.hex \
        research/work-items/RE-001-node115-foundation-listing/records.json \
        research/work-items/RE-012-node115-ip-config-file/rebuilt.hex \
        research/work-items/RE-012-node115-ip-config-file/records.json | tar -x -C "$old"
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

# RE-002 · Tokio TCP deadline cleanups

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x2aa8ca0..0x2aa8d2d | 119 | 141 | 6 |
| 0x2aa91e0..0x2aa9264 | 110 | 132 | 6 |
| 0x2aaa0e0..0x2aaa16d | 119 | 141 | 6 |
| 0x2aaa460..0x2aaa4ed | 119 | 141 | 6 |
| 0x2aaa730..0x2aaa7b4 | 110 | 132 | 6 |
| 0x2ac3470..0x2ac34e9 | 101 | 121 | 5 |
| 0x2ac5520..0x2ac55c0 | 132 | 160 | 7 |
| 0x5a3bb10..0x5a3bb6d | 82 | 93 | 4 |
| 0x5a3fbc0..0x5a3fcae | 205 | 238 | 12 |
| 0x5a419b0..0x5a419e3 | 48 | 51 | 1 |
| 0x5a419f0..0x5a41a78 | 111 | 136 | 9 |
| 0x5a41f10..0x5a41fbe | 153 | 174 | 8 |
| 0x5a44d30..0x5a44dde | 148 | 174 | 9 |
| 0x5a45960..0x5a45a8e | 279 | 302 | 8 |
| 0x5a462f0..0x5a4637d | 125 | 141 | 6 |
| 0x5a466a0..0x5a46724 | 116 | 132 | 6 |
| 0x5a46730..0x5a46884 | 309 | 340 | 10 |
| 0x5a46b70..0x5a46c38 | 178 | 200 | 7 |
| 0x5a47120..0x5a471ad | 125 | 141 | 6 |
| 0x5a47700..0x5a4778d | 125 | 141 | 6 |
| 0x5a47790..0x5a47814 | 116 | 132 | 6 |
| 0x5a47a00..0x5a47a77 | 103 | 119 | 6 |
| 0x5a47e40..0x5a47e89 | 62 | 73 | 3 |
| 0x5a47f20..0x5a47fea | 189 | 202 | 4 |
| 0x5a483f0..0x5a4845d | 99 | 109 | 3 |
| 0x5a485d0..0x5a48643 | 100 | 115 | 4 |
| 0x5a59590..0x5a59630 | 138 | 160 | 7 |
| 0x5a5b2e0..0x5a5b3a6 | 181 | 198 | 5 |
| 0x5a5c270..0x5a5c2d6 | 89 | 102 | 4 |

The [replay](rebuild.py) resolves 29 existing TCP cleanup windows.
The [frame reader](../RE-012-node115-frame-read/),
[chunk writer](../RE-012-node115-chunk-write/),
[deadline](../RE-012-node115-client-deadlines/),
[TCP client](../RE-012-node115-tcp-client/),
[greeting writer](../RE-012-node115-greeting-write/) and
[greeting reader](../RE-012-node115-async-greeting/) packets
supply the original unlinked compiler sections. Their hashes and
relocation tables are unchanged. Initially 3,891 positions agreed.
All 4,441 bytes agree after 176 placements.

## Placement and limits

The two Sleep drops call the same local timer twice. Additional
calls outside those drops confirm the timer placement for the
listener and the client. The same Arc and panic slots and the
same unwind destination recur across both groups. The connect
cleanup calls the connect_mio helper and the I/O error drop.
The connect_mio destination is supported by three references
in 0x5ab3b90.

The twelve completion, timeout and transfer destinations come
from separate code outside all 29 measured intervals. For each
role at least two call sites must agree. The assignments use the
compiler symbols and prior record ordering, including the distinct
read_header and read_exact drops. Only original section metadata
and the surveyed caller references supply operand predictions.
The earlier packets' recorded operand values are excluded.

[Verification](verify.py) independently decodes the caller sites
and all linked references with Capstone. It rejects 176 shifted
fields, 496 competing assignments and 4,441 one-bit corruptions.
The final comparison is unmasked. No whole-node, complete caller,
transitive helper or runtime claim is made.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-tcp-deadline-drops-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-012-node115-greeting-write/rebuilt.hex \
        research/work-items/RE-012-node115-greeting-write/records.json \
        research/work-items/RE-012-node115-frame-read/rebuilt.hex \
        research/work-items/RE-012-node115-frame-read/records.json \
        research/work-items/RE-012-node115-client-deadlines/rebuilt.hex \
        research/work-items/RE-012-node115-client-deadlines/records.json \
        research/work-items/RE-012-node115-tcp-client/rebuilt.hex \
        research/work-items/RE-012-node115-tcp-client/records.json \
        research/work-items/RE-012-node115-chunk-write/rebuilt.hex \
        research/work-items/RE-012-node115-chunk-write/records.json \
        research/work-items/RE-012-node115-async-greeting/rebuilt.hex \
        research/work-items/RE-012-node115-async-greeting/records.json | tar -x -C "$old"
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

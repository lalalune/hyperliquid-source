# RE-002 · Tokio core task and DNS polls

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x15fdaf0..0x15fdc0c | 231 | 284 | 13 |
| 0x15fe100..0x15fe216 | 225 | 278 | 13 |
| 0x15fe660..0x15fe7e6 | 319 | 390 | 17 |
| 0x2e913f0..0x2e9158f | 343 | 415 | 18 |

Four TLS runtime census entries agree on 1,118 of 1,367 bytes before
placement. All 61 fields are reconstructed without taking any operands
from the four measured ranges. Four thread-local references use the
GOTTPOFF initial-exec to local-exec relaxation. Other callers independently
identify all three stage helpers. The JoinHandle caller at 0x15eccb0 is
the only 1,501-byte FDE with the same call at offset 510 as the disjoint
0x15ec6e0 at offset 485.

Two time-reading helpers share the location used by 0x14e5aa0. Their
different unwind tails suggest a pairing with the Core poll variants.
The DNS helper contains a ToSocketAddrs call and a reference to the
Hyper fork path. Its diagnostic and source location select one of seven
matching stage panic records and one of five blocking task panic records
by proximity. These assignments are hypotheses tested by the complete
byte comparison. The DNS drop size and two disjoint error drop references
identify the 48-byte cleanup routine. This packet gives no additional
credit for those helpers. Exact upstream versions and original generic
type parameters remain unknown.

Capstone checks each destination and relaxation. A shift by eight changes
62 bytes across 61 trials. Another 242 substitutions, including reversed
time-reading choices and duplicate panic and location records, differ by
677 bytes in aggregate. Flipping bit zero fails at every byte position.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-core-clock-dns-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-node115-rust-tls-runtime-census/bodies.bin \
        research/work-items/RE-002-node115-rust-tls-runtime-census/census.json | tar -x -C "$old"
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

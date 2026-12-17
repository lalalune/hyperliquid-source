# RE-002 · Tokio and hyper-tls vectored writes

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Prior equal | Final equal | Fields |
|---|---:|---:|---:|---:|
| 0x14e1e50..0x14e1e8f | 59 | 59 | 63 | 2 |
| 0x15ceb30..0x15ceba7 | 113 | 113 | 119 | 2 |
| 0x175cc00..0x175cc3f | 59 | 59 | 63 | 2 |
| 0x2a009b0..0x2a009ef | 58 | 58 | 63 | 2 |
| 0x2a009f0..0x2a00a2f | 57 | 57 | 63 | 2 |
| 0x2cece20..0x2cece97 | 112 | 112 | 119 | 2 |

Six HTTP/H2 compiler sections initially match 458 of 490 bytes.
Each method appears in two adjacent tables, 72 bytes apart. Both
tables assign the same write method three slots before the vectored
entry and agree on all three neighboring methods.

The four Tokio default implementations each call that write method
twice. Each hyper-tls method uses the inner writer called by its
42-byte scalar wrapper, plus a common shared method. Independent
callers corroborate both inner writers and the shared method. No
operands from the measured methods enter the predictions.

The independent verifier decodes all 12 fields. Shifting each
destination by eight gives 12 differences. Another 96 substitutions
give 344 differences. Single-bit changes fail at all 490 positions.
These checks cover complete FDEs and leave the concrete type
arguments and original dependency versions open.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-h2-vectored-write-link
base=01575904e0c37539c0959ccd327fc97bebb8b0b6
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows/deps-wave-3929.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-i3929-http-h2-hyper-tls-census/bodies.bin \
        research/work-items/RE-002-i3929-http-h2-hyper-tls-census/census.json | tar -x -C "$old"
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

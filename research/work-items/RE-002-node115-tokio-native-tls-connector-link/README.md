# RE-002 · Native TLS connector paths

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x158a1e0..0x158a374 | 390 | 404 | 4 |
| 0x15d1650..0x15d1876 | 498 | 550 | 15 |
| 0x2631a70..0x2631b84 | 260 | 276 | 4 |

The first connector uses an exact SSL creation slot, a TCP cleanup
sequence confirmed by a separate drop, and one of three OpenSSL
ConnectConfiguration bodies. Two disjoint callers identify the other
two. The resume method uses the remaining SSL_do_handshake helper after
two disjoint callers identify the other choices. Separate local I/O
error callers supply the cleanup target. These tests exclude all three
measured FDEs from the placement inputs.

Twelve prior fields in two Wave 2 comparisons remain unchanged. The
prior comparison reached 1,195 of 1,230 bytes. Separate eight-byte
destination shifts yield 23 differences. Across 75 rejected alternative
placements there are 182 differences. All 1,230 single-bit changes fail.
The comparison covers the three linked methods. Other OpenSSL helpers,
imported library bytes and the complete executable are separate.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-native-tls-connector-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-node115-thinlto-wave2-census/bodies.bin \
        research/work-items/RE-002-node115-thinlto-wave2-census/census.json \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-code.bin \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-comparison.json \
        research/work-items/RE-002-node115-zforks-thinlto-byte-matches/bodies.bin \
        research/work-items/RE-002-node115-zforks-thinlto-byte-matches/records.json | tar -x -C "$old"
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

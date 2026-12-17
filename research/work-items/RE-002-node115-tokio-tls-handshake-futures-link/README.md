# RE-002 · Tokio native TLS handshake futures

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x16fcf20..0x16fd057 | 280 | 311 | 8 |
| 0x1706070..0x17061e3 | 332 | 371 | 10 |
| 0x229bb90..0x229bcd2 | 291 | 322 | 8 |
| 0x2331a80..0x2331be2 | 315 | 354 | 10 |

Two pairs of future polls use OpenSSL accessors and the same panic
constructor. An inline handshake outside the four measured FDEs has
both source records and both diagnostic references for the first group.
The next two groups follow in address order, using the nearby BIO
assertion strings and the source locations at lines 274 and 363.
The two connector helpers set verification before checking the result.
The two resume helpers check the result without the setup call.
Their imports and error cleanup pairs are disjoint from every measured
body. The correspondence by group order remains a placement hypothesis.

Five placements in the existing Wave 2 record are unchanged. The prior
comparison reached 1,238 of 1,358 bytes. Shifting each of 36 destinations
by eight separately yields 37 differences in aggregate. The 92 rejected
alternatives yield 203 differences. A one-bit change at each of 1,358
bytes fails the comparison. This resolves the local poll bodies only.
The linked helpers, TLS library files and complete node remain separate.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-tls-handshake-futures-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-node115-thinlto-wave2-census/bodies.bin \
        research/work-items/RE-002-node115-thinlto-wave2-census/census.json \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-code.bin \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-comparison.json \
        research/work-items/RE-002-node115-rust-vendor-wave6-census/bodies.bin \
        research/work-items/RE-002-node115-rust-vendor-wave6-census/census.json \
        research/work-items/RE-002-node115-zforks-wave3-byte-matches/bodies.bin \
        research/work-items/RE-002-node115-zforks-wave3-byte-matches/records.json | tar -x -C "$old"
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

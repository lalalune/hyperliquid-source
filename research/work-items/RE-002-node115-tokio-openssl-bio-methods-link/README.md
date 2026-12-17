# RE-002 · OpenSSL BIO method construction

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x14e2c70..0x14e2faf | 645 | 831 | 49 |
| 0x17425d0..0x174290f | 646 | 831 | 49 |

The BIO registration code has matching OpenSSL imports in both
instantiations. A separate third constructor identifies the callback
order. Complete FDE lengths, BIO accessors and TCP read and write calls
identify the corresponding callbacks. The puts callbacks refer to the
write callbacks. Each control, read and write trio shares one TLS
context assertion. The destroy and boxed-cleanup helpers refer to the
same stream-state drop. That drop agrees with a separate verified TCP
drop on the poll-event, close and registration targets.

Placement uses only disjoint callers, callbacks, helpers, named imports
and the unique terminated BIO name. Correlation by callback groups is
a hypothesis checked across both complete bodies. The initial comparison
reached 1,291 of 1,662 bytes. Separate eight-byte shifts at all 98 fields
yield 99 differences. The 214 alternate placements yield 388 differences
in aggregate. All 1,662 one-bit probes fail. Callback implementations,
OpenSSL shared libraries and the complete executable remain separate.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-openssl-bio-methods-link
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

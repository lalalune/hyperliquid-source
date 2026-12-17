# RE-002 · OpenSSL stream connection

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x14ce260..0x14ce3c3 | 292 | 355 | 16 |
| 0x16d5590..0x16d56f3 | 292 | 355 | 16 |
| 0x2330280..0x23303e3 | 292 | 355 | 16 |

Three OpenSSL connector callers identify the three stream bodies. Each
uses BIO creation, OpenSSL setup and connect imports and an SSL error
builder called by a separate handshake. The three exact ErrorStack drop
methods identify the first matching 24-byte, alignment-eight vtables.
The first group has two additional candidate tables. All are tested.
The nearest preceding unwrap string before each formatter diagnostic
supplies the literal. Two other callers independently use the first and
third strings. The source records agree on openssl/src/ssl/mod.rs line
4054 column 48. Vtable selection and source order are placement
hypotheses. No measured body supplies an input to the placements.

The original 876 of 1,065 matching bytes include no previous placements.
All 48 separate eight-byte shifts fail. Alternative placements fail
in 102 trials with 233 differing bytes. Each single-bit change at every
byte fails. Only the linked bodies are established. The formatter types,
callback implementations and linked libraries remain outside this proof.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-openssl-connect-link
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

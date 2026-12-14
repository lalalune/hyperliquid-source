# RE-002 · Tokio connect_mio and TCP polling

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Compiler bytes equal | Prior equal | Final equal | Fields |
|---|---:|---:|---:|---:|
| 0x2b13800..0x2b13a23 | 440 | 487 | 547 | 27 |
| 0x2e4bf40..0x2e4bf64 | 32 | 32 | 36 | 1 |
| 0x5a5be00..0x5a5be78 | 93 | 93 | 120 | 8 |

The three linked bodies match 703 of 703 bytes. The raw
inputs are the original [Wave 2 section](../RE-002-node115-thinlto-wave2-census/census.json),
[vendor object](../RE-002-node115-vendor-census/census.json)
and [TCP client cancellation](../RE-012-node115-tcp-client/records.json).
Wave 2 had twelve [earlier placements](../RE-002-node115-thinlto-external-slots-link/linked-comparison.json).
Replay derives those twelve destinations from the pinned prior
candidate, reapplies them to the original ET_REL body and requires
exact equality to the previous 487-byte-agreeing candidate before
finishing the placement.

## Independent predictions

The state dispatch at +25 references the table whose four signed
entries point to the compiler's entry, completed panic, poisoned
panic and resumed blocks. The stream location at 164:18 and the
current handle, registration and poll-ready calls are shared with
other TCP sites including `0x2afae20`, `0x15b0630` and `0x16f5e80`.
Their stream-drop calls independently bind the local PollEvented and
Registration pair through the exact `0x2ab8760` helper.

The two remaining Rust location families have eight and five
possible copies. Excluding all three measured FDEs, [replay](rebuild.py)
finds a single unused copy in each family by scanning other FDEs
for RIP-relative LEA encodings. The stream copy also precedes two
location records used by `0x2b782e0`. This is a placement inference.
[Verification](verify.py) decodes the recorded external references
independently with Capstone. The separate cancellation body uses
the other pair of local drops shared by `0x5a4fb20`, `0x5a50650`
and `0x5a5e290`. Three 119-byte callers predict the same vectored
poll destination at `0x5cf2650`.

The raw 36-byte body occurs under multiple compiler symbol names.
The match does not uniquely identify the generic receiver, dependency
version or full build. All 36 shifted fields and 26 alternative
placements fail. A single-bit mutation in each of 703 byte positions
fails. No masks or measured operand substitutions are applied.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned rebuilds. This check does not recompile the dependency
censuses.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-connect-mio-link
base=90e0963d5bc14d6950d6cc3f4abd5d0ef5c54b24
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-node115-thinlto-wave2-census/bodies.bin \
        research/work-items/RE-002-node115-thinlto-wave2-census/census.json \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-code.bin \
        research/work-items/RE-002-node115-thinlto-external-slots-link/linked-comparison.json \
        research/work-items/RE-002-node115-vendor-census/bodies.bin \
        research/work-items/RE-002-node115-vendor-census/census.json \
        research/work-items/RE-012-node115-tcp-client/rebuilt.hex \
        research/work-items/RE-012-node115-tcp-client/records.json | tar -x -C "$old"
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

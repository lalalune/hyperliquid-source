# RE-002 · TCP and ABCI limited display helpers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x24a6610..0x24a67b5 | 397 | 421 | 6 |
| 0x2600090..0x2600108 | 100 | 120 | 5 |
| 0x2600210..0x2600288 | 100 | 120 | 5 |
| 0x5829da0..0x5829e18 | 102 | 120 | 5 |
| 0x582a1a0..0x582a218 | 102 | 120 | 5 |

All five upgrades use the registered raw Rust bodies. The two RE-012
frame-length diagnostics and two RE-009 ABCI integer diagnostics each
have a 120-byte LimitedDisplay layout. Their raw bytes agree, although
the compiled symbol names and source origins differ. The distinct
concrete types remain inferred. The fifth FDE is the RE-008 unsigned
reference formatter itself. The original transport, ABCI and rust-core
attributions remain separate.

The listener and RPC groupings are constrained by two independent
caller references per FDE. Disjoint Perp, Spot and decibps formatting
bodies give the integer method addresses at two sites apiece. Adjacent
lock-release formatters identify each limited writer table, format
string, writer method and ellipsis. The listener integer method uses
six signed fields that agree across four disjoint 421-byte peers.
The verifier independently decodes all fields and confirms the full
decimal digit-pair table. No destination is read from any measured
body during placement. This comparison excludes external tables and
callees.

Placing 26 fields takes 801 matching positions to 901. The single-field
shifts produce 26 differences. The 72 alternative substitutions produce
254 differences, and a single-bit change at each offset is rejected.

## Offline replay

Run at repository root with Python 3.14, GNU readelf, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-limited-display-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-012-node115-frame-read/rebuilt.hex \
        research/work-items/RE-012-node115-frame-read/records.json \
        research/work-items/RE-009-node115-abci-evm-filter-identity/paired.bin \
        research/work-items/RE-009-node115-abci-evm-filter-identity/paired.json \
        research/work-items/RE-008-node115-consensus-referenced-helpers/format.bin \
        research/work-items/RE-008-node115-consensus-referenced-helpers/format.json | tar -x -C "$old"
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

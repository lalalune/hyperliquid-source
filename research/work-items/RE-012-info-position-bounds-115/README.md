# RE-012 #3921 · Where does the position scan get its adjacent bounds?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on 3a334cdf85. Static analysis only. Linked addresses below have
exclusive ends. No captured program or generated probe was run.

## Observations

The [grouped tree](../RE-012-position-integer-115/grouped-tree/README.md)
scan at 0x2f063f0 sets words at rsp+0x140 and rsp+0x148 to 1 and 0
before passing rsp+0xb0 to the collector at 0x2f065d1. The collector
uses those same offsets +0x90 and +0x98 inside a 0xb8-byte iterator.
Its calls at 0x2ee4abb and 0x2ee524d are the two direct references
to 0x2f12bf0. Both functions advance the ring by 40 bytes or call
0x2f07550 for the tree. The collector takes the value address at
key +8. Empty output stores (0, 8, 0) at +0x160 through +0x16f.
Populated output advances by 32. The caller reads +16 and +24 at
0x2f06783 and 0x2f06787. [census.json](census.json) preserves the
instruction bytes, object symbols, relocations and controls.

## Interpretation and comparison

[rows.rs](rows.rs) models the adjacency in the MIT
[scan](../../../src/node115-risk-candidate-scan/rows.rs) using two
borrowed cursors. For each lower key and input reference, pair the
next key as the upper bound. A trailing None leaves the
last row unbounded, including a singleton. Zip stops immediately for
an empty input. The upper option occupies +0 and +8, the borrowed
value pointer +16 and the copied lower key +24. The 32 input bytes
beside each ring key remain opaque. Type and field names are inferred.

| Complete FDE | Dependency | Raw equal | Fields | Placed equal | Same-size candidates |
|---|---|---:|---:|---:|---:|
| 0x2ee49a0..0x2ee54e3 | alloc Vec collector | 2822 | 17 | 2883/2883 | 7 |
| 0x2f12bf0..0x2f12d0d | core Iterator::nth | 277 | 2 | 285/285 | 123 |

Each is the unique match among same-size single-start #115 FDEs
outside its object relocation fields. Only four-byte ELF references
are placed using S + A - P. Changing each destination in turn and
flipping an entry opcode independently fail. Skipping a pair before
projecting the key produces a 2920-byte collector. Its nth still
has 285 bytes but differs in 136 positions outside both sets of
fields. CFI bytes and decoded LSDA call sites agree for both roots
and all three supporting bodies. The latter place at 0x2f07550
(500/516 raw), 0x2ef3770 (130/142) and 0x2ef3680 (217/233).
No extra credit for helpers. The [closure inventory](../RE-001-node115-seven-component-closure/members.tsv)
cites the collector in info-api and traces nth only through it.
Both are also reachable from dex-registry and counted once here.

[census.py](census.py) checks B-tree panic locations, path bytes,
dynamic slots and runtime bindings. The enclosing 0x2f063f0 scan,
runtime internals, linked unwind addresses and whole-component
identity remain open. No acceptance change.

## Replay

Run from repo root with cached dependencies and fresh build directories.
[build.sh](build.sh) uses the locked risk-question-entry allocator and
the margin-rows ThinLTO driver. Rustc 1.95.0 uses opt-level 3, overflow
checks, 16 rlib codegen units and five for ThinLTO. [offline.log](offline.log)
records both builds and comparisons.

```sh
set -eu
p=research/work-items/RE-012-info-position-bounds-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i33W work/i33X; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c bounds.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i33W/bounds.sha256 work/i33X/bounds.sha256
```

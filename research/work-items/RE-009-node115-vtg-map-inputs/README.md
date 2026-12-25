# RE-009 · #11359 · Ten P map alternatives in checkpoint slot 32

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The compact reader lost slot 32 for these alternatives even with empty
maps. These ten jump-table indices share seven visitors and six tree
layouts. P supplies the map at offset 8 to a descriptor with size 32.
Each visitor hands keys, values and the count to 0x41adc70. The existing
ABCI map append logic applies to the newly established field kinds.

## Layouts

Indices in the first column are hexadecimal. Add 0x14 for the stored
word. Widths in the last column exclude ring padding. A 24-byte key is
a vector header. Its pointed-to bytes determine equality. The other
keys are stored inline.

| P | Visitor | Tree iterator | Ring stride | Key, value widths |
| --- | --- | --- | --- | --- |
| 02 | 0x3c55910 | 0x37cbc70 | 32 | 24, 8 |
| 07 | 0x3c5fa70 | 0x37cba50 | 32 | 24, 4 |
| 08 | 0x3c63a30 | 0x37c50e0 | 32 | 24, 1 |
| 0c, 0e | 0x3c66eb0 | 0x37c50e0 | 32 | 24, 1 |
| 10 | 0x3c67630 | 0x37c8be0 | 33 | 32, 1 |
| 11, 5c | 0x3c51580 | 0x37c3350 | 21 | 20, 1 |
| 46, 47 | 0x3c5fe30 | 0x37c3570 | 16 | 8, 1 |

The 32-byte keys start at tree offset zero with their parent at 0x160.
The other layouts start with the parent. The two visitors using
0x37c50e0 have distinct value descriptors and agree on the one-byte
projection in the exercised inputs. No logical type or enum name for
those bytes is inferred.

## Offline reproduction

From the repository root with the pinned artifact and the Python
dependencies of the previous VTG packets installed, run the following.

```sh
python3 -B research/work-items/RE-009-node115-vtg-map-inputs/replay.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

The replay interprets the ELF as data. The first pass intercepts visitor
handoffs and checks every head and valid length for capacities 1 through
8, plus five shapes per tree iterator. The second pass interprets the P
collector and compares empty, three-entry and eleven-entry maps under
both physical layouts for every index. It records encoded subtrees and
roots for 60 individual inputs, ten same-index sequences and three mixed
sequences. Dense mixtures are split into two groups to fit the previous
harness's 1 MiB allocator. The sparse mix contains all ten indices.

Rust compares the results for both candidates and map keys. Separate
checks reject truncated ring storage, a duplicate key, a missing child
and a misdeclared count for each index. The compact reader's existing
ownership and malformed-input rules apply. See `offline.log` for the
original failure and Linux results. Fifteen indexed P alternatives remain
unresolved at this revision. Full slot acceptance, binary identity and
whole-node equivalence are open.

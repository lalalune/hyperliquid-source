# RE-007 #3920 · Three owning-iterator functions of the DEX registry

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives these three functions, none of which had a
comparison window?

| FDE | Function | Build | Bytes | Raw-equal | Equal outside fields |
|---|---|---|---:|---:|---:|
| `0x231d880..0x231da00` | `into_iter().take(n).collect()` in place, 168-byte rows | `moves`, 4 units | 384 | 352 | 348/348 |
| `0x2824070..0x282415c` | drop of an owning iterator, 88-byte records | `moves`, 4 units | 236 | 208 | 208/208 |
| `0x59d1a70..0x59d1b5c` | drop of an owning iterator, 88-byte records | `moves`, 1 unit | 236 | 213 | 208/208 |

Total 856 bytes. All three have an exception table equal to the target's (44 and 2 × 32 bytes).

## Findings

- The 88-byte record is an enum in the capacity word of a string: either an owner of lists, or a
  string, or one of three unit values.
- `0x2824070` and `0x59d1a70` come from one source. The first tests the tag with `js; je`, the
  second with `jle`. The difference is whether the record's drop is inlined at link time (four
  units) or before it (one unit).

## Harness

`jem.rs` is the file of the
[sub-deployer packet](../RE-007-node115-dex-registry-sub-deployers-changed/). No Cargo
dependencies. The match depends on the unit count.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), Linux x86-64, rustc 1.95.0. The behaviour tests cover
  partly used iterators, every `take` length and drop order.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no
  window. After: equal lengths and no difference outside relocation fields. Each of the 764
  single-bit changes outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The
  node was not run.

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-small-containers/verify.py
```

The verifier makes both builds twice, runs the tests, compares the three functions and
requires `bodies.bin` and `census.json` to be reproduced.

## Limits

- `Lists` in `record.rs` is a stand-in for an owner whose drop is a separate function in the
  target (`0x2775db0`, `0x5946950`, `0x5b0c100`). Its fields are not reconstructed and those
  callees differ. So do the element drop `0x277fc00` and the callee `0x5b15df0`.
- The component follows the [owner table](../RE-001-node115-function-owners/), which lists all
  three as leads because of their callers. It is not proved.
- GOT and data targets are recorded; their contents are not compared.
- Names and row meanings are inferred. Equal code does not prove the original source text.
- No gate changes. `identity` stays `false`.

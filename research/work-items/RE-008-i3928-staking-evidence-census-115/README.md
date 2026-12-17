# RE-008: node #115 functions that name a staking type or source file

- Component ID: staking (#3928)
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for references, inference for ownership
- Scope: all of `.text`. No window is registered, and no gate or denominator is set.

## Result

315 functions (1,262,431 B) refer to one of 188 constants that name a staking type or a path under `l1/src/staking.rs`
or `l1/src/c_staking/`. The byte scan and the disassembly agree on all 315. `census.tsv` lists them.

Registered owner of these functions when the packet was written (the script prints the live split on each run):

| Registered as | State types and paths | Bytes | Staking actions only | Bytes |
| --- | ---: | ---: | ---: | ---: |
| uncompared | 86 | 325,484 | 26 | 139,237 |
| staking | 50 | 349,224 | 3 | 28,962 |
| vendored-crates | 25 | 54,319 | 76 | 237,159 |
| foundation | 19 | 60,524 | 6 | 33,255 |
| action-wire | | | 20 | 27,460 |
| exchange | 1 | 5,724 | | |
| consensus | 3 | 1,083 | | |

What this means for the identity denominator:

- The 152-function staking work list is not the remaining staking code. It was made by address proximity, and
  [RE-008-i3928-staking-residual-ownership-115](../RE-008-i3928-staking-residual-ownership-115/README.md) finds 32
  staking functions in it. This census finds 86 uncompared functions that name staking state types.
- `total_function_windows` cannot be set yet. One rule is needed first: whether a decoder of a staking type belongs to
  staking or to the serde crate it instantiates. Main uses both today, as the staking, foundation and vendored-crates
  rows show.

## Reproduce

```sh
python3 -B research/work-items/RE-008-i3928-staking-evidence-census-115/census.py
python3 tools/run_tests.py --only tests/test_staking_evidence_census_115.py
```

Python 3 with capstone. Raw output is in `offline.log`. The ELF reader is shared with the packet linked above.

## Limits

This is a lower bound. Serializers, accessors and most logic carry no type-name constant and are missed: the registered
staking windows include hundreds of those. The type list in `census.py` is written by hand from names seen in #115 and
the registry, so a staking type that is not in it is missed too. A name shows what a function reads, not which crate
instantiates it. General names (`Vote`, `Proposal`, `Delegations`) were assumed to be the staking ones.

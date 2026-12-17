# RE-001: which component owns each node #115 function?

- Components: all 23. Issue: #3929.
- Target: Linux x86-64 node #115, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for reference counts; inference for ownership. No gate changes, and
  `total_function_windows` stays null for every component.

## Method

[ownership.py](ownership.py) decodes all 135,313 `.text` unwind ranges with Capstone 5.0.7 (no undecoded
bytes) and records direct branches, branches through GOT slots, address-taken functions and pointers in
relocated data. A function that references a panic `Location` is tied to that source file, and so to a
component through the patterns in `research/components.json`. The binary is read as data and never run.

## Result 1: a measured lower bound per component

2,461 functions (4,751,143 bytes) reference a first-party `Location`; 2,002 of them reference one component
only. [location-functions.tsv](location-functions.tsv) lists them.

| Component | Functions with its Locations | Bytes | Of which no other component's | Bytes |
| --- | ---: | ---: | ---: | ---: |
| `foundation` | 839 | 1,675,149 | 724 | 881,530 |
| `serialization` | 100 | 61,605 | 91 | 47,146 |
| `storage` | 21 | 32,810 | 17 | 26,929 |
| `transport` | 62 | 258,511 | 17 | 16,827 |
| `consensus` | 54 | 213,310 | 39 | 77,268 |
| `node-runtime` | 99 | 511,574 | 50 | 103,067 |
| `abci` | 41 | 89,230 | 32 | 34,349 |
| `action-wire` | 15 | 147,163 | 12 | 12,157 |
| `action-dispatch` | 0 | 0 | 0 | 0 |
| `exchange` | 102 | 611,186 | 34 | 63,459 |
| `orderbook` | 176 | 741,482 | 44 | 44,003 |
| `risk` | 117 | 384,117 | 22 | 20,111 |
| `assets` | 783 | 2,020,566 | 509 | 723,538 |
| `fees` | 17 | 32,890 | 2 | 480 |
| `vaults` | 5 | 17,319 | 1 | 1,649 |
| `bridge` | 6 | 8,366 | 6 | 8,366 |
| `evm` | 10 | 83,860 | 5 | 14,989 |
| `staking` | 5 | 10,058 | 5 | 10,058 |
| `dex-registry` | 373 | 1,177,785 | 197 | 318,531 |
| `l1-shared` | 39 | 142,060 | 24 | 46,826 |
| `info-api` | 131 | 131,304 | 127 | 82,156 |
| `evm-rpc` | 48 | 145,280 | 41 | 115,518 |
| `constants` | 4 | 9,294 | 3 | 788 |

A function with several components' Locations appears once per component, so rows do not add up to the total.

For 17 components the gate packets list these functions. This decode was written separately and reproduces
all 17 lists exactly. Foundation, serialization, consensus, staking and constants have no comparable list in
their records. `action-dispatch` has no `Location` of its own; its scope rests on the router switch.

This is a lower bound, not a denominator. Functions without a panic site are missing, and inlining can place
one file's `Location` in another module's function.

## Result 2: callers do not identify the owner

| Rule | Agrees with the registered component | Disagrees |
| --- | ---: | ---: |
| Function references Locations of one component | 576 | 25 |
| Every caller belongs to one component | 89 | 159 |

The comparison uses the first-party windows in `research/byte-windows.json` that cover a whole unwind range.
Some of those labels were themselves chosen from Locations, so 576/601 is consistency, not independent
accuracy. The second row rules out growing component denominators through the call graph. The same objection
applies to assigning crates by which crate depends on them.

## Result 3: the ten reassignments suggested on December 11

| Crate | Target function | Evidence | Decision |
| --- | --- | --- | --- |
| `node115-quantity-notification` | `0x4483500` | Locations in `l1/src/qtys/impl_ntl.rs` and `impl_sz.rs` | Moved from risk to assets |
| `node115-quantity-source` | `0x446bdd0` | Locations in `l1/src/qtys/impl_ntl.rs` and `mod.rs` | Moved from vaults to assets |
| `node115-quantity-preparation-adapter` | `0x41c57f0` | Location in `l1/src/wire_qty.rs` | Already in assets |
| `node115-f64-powi-leaf` | `0x63f0080` | Registered as compiler-builtins `__powidf2` | Unchanged |
| `node115-three-digit-decimal` | `0x179b360` | Registered as `http` `StatusCode::from_bytes` | Unchanged |
| `node115-json-string-scanner` | `0x5c56b60` | Registered as `serde_json`; 1,378 calling functions | Unchanged |
| `node115-json-error-position` | `0x1def7c0` | Only `serde_json` Locations; calls `Error::fix_position` | Unchanged |
| `node115-signed-scalar` | `0x2935ae0` | No Location; no single-component caller | Unchanged |
| `node115-price-list-retain` | `0x366ce20` | No Location; its one caller is in assets, which Result 2 shows is weak | Unchanged |
| `node115-replica-response-json` | `0x506e230` | No first-party Location; reached only from node-runtime | Unchanged |

## Result 4: library functions inside component closure evidence

35 entries (29 functions) in the gate packets are registered library bodies; `records.json` lists them.
Five contain the component's own Locations, so they are library generics compiled for that component. The
rest should not count as first-party scope. The RocksDB wrappers claimed by storage and abci are named for
what they are. Names in bridge, evm, dex-registry, action-dispatch and l1-shared describe how the component
uses the function. Two `action-wire` names were wrong: its "signing digest builder" `0x44e5db0` is `alloc` slice `concat`, and its "error
template decoder" `0x1680500` is `core::fmt::write`. That packet is corrected here. Three generic
`Map::try_fold` bodies and one `Vec::from_iter` body account for four of the five mixed cases.

Also fixed: `src/node115-link-staking-logical-state` shared its package name with
`src/node115-link-staking-state`, which has a different API. It now uses its directory name.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-fde-component-ownership/ownership.py
python3 -m unittest tests.test_fde_component_ownership_115
```

`--dump FILE` writes the whole reference graph for other queries. Counts derived from the target must match
exactly. The registry changes often, so its comparison is a snapshot: library identities may be added but not
withdrawn. Five negative controls cover changed counts, a changed table row and an invented library entry.
Output is in [offline.log](offline.log).

## Next

About 59,700 functions are neither registered dependencies nor tied to a first-party `Location`. They need evidence other than panic sites and callers. The
largest candidates are type-name strings in `serde` and `Debug` implementations, and codegen-unit order.

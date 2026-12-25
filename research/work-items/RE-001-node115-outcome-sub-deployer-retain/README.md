# RE-001 #3906: L1Map::retain over sub-deployer sets with a five-valued key

- Component: foundation; dependencies: none. Issues: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `404a61275f`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,381 bytes, 1,349 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3ce91a0` | 1,381 | main | `L1Map::retain over sub-deployer sets, five-valued action key (caller 0x469eb80)` |

Builds: `main` is `harness/Cargo.toml`, 5 units.

`L1Map::retain` with the filter "the user set is not empty", for the table of sub-deployers by deploy action.

Observed in the node code

- 0x3ce91a0 has the same 295 instructions as its twin 0x3ce9710 (RE-007-node115-dex-registry-sub-deployers-changed) but for four call targets and one constant: an absent key is 5 here
  (`cmp sil, 5`) and 0x17 there. So the key is a one-byte enum with five values; the row is the same 32 bytes (key, set of 20-byte users).
- A ring is filtered in place by 0x454e780. A tree is walked with the lower-bound search 0x35c0bd0 and rows whose set is empty are taken out through 0x35b6880; then a
  tree below 0x20 rows goes back to a ring. 0x454e780, 0x39094e0 and 0x393fa50 are shared with the
  twin; the lower-bound search (twin: 0x35c0f20), the tree removal (twin: 0x35baeb0) and the tree-to-vector collection (0x3db0790, called twice; twin: 0x3dd7cd0) are separate instances.
- The only caller is 0x469eb80. It holds the texts "duplicate sub-deployer" and "too many sub-deployers" and, unlike the caller of the twin (0x469e2e0), no text or comparison about
  the deployer. The five-valued action of RE-001-node115-alt-vote-ordering (`SubDeployerVariant`, outcome deploy operations) fits; that identification is an inference.

Not solved: the caller 0x469eb80 (2,213 bytes) is in the harness as `changed` and comes out at 2,314 bytes here. It is not registered.

The harness is the one of the RE-007 packet with the key reduced to five values, the deployer check removed and the tests left out.

Inferred: all names.

Build devices: a cdylib crate at five codegen units; extra users of B-tree operations (`take_user` to `reset_table`, module `many`) and twelve filler functions (`root_0` to
`root_7`, `root_12` to `root_15`), a subset of those of the RE-007 packet that a search over such sets and unit counts picked. They decide how rustc merges the units and say
nothing about the node's own calls. Of 4, 5 and 6 units only five give equal code (1,305 bytes at four, 1,919 at six).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 7 referenced symbols: 6 equal body; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-outcome-sub-deployer-retain/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-outcome-sub-deployer-retain/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

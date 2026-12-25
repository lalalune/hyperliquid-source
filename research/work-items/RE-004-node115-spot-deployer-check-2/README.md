# Owner check of a spot deploy action, copy 0x2c58950

- Component: assets; dependencies: none. Issues: ['#3908', '#3929'].
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `eddbee914b`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (786 bytes, 722 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c58950` | 786 | box | `node115_spot_deployer_check::deploy::w00::check::<node115_spot_deployer_check::deploy::ShortState>` |

Builds: `box` is `harness/Cargo.toml`, 2 units, flags `['--cfg=k0']`.

**What the function does.** `fn(out, state: &State, user: &User, action: &SpotDeployAction) -> Result<(), L1Error>`. Same check as its twins 0x55cee20 and
0x55cf140 (RE-004-node115-spot-deployer-check, from which this harness is taken): it collects the tokens that the action names and returns an
error unless the user is the deployer of each one (`Option<User>` at token +0x142, row 0x158), where an active validator or the zero address stands for
"no deployer". Tokens are read at state +0xb0/+0xb8, pairs at +0x98/+0xa0. The first spot deploy handler 0x2948700 calls this copy.

Observed: offsets, sizes, error tags (0x66, 0xee, 0xef, 0xfa, 0x154, `Ok` 0x1a2), the string, panic locations (l1/src/spot_meta.rs:119:33 and 590:25)
and call targets. Inferred: the names.

**What differs from 0x55cf140.** Only the order of two cold blocks (the call of `handle_alloc_error` stands before the `Option::unwrap` panic) and the copy
of `box_new_uninit` that is called (0x2b7b820). One more `Box::new(())` in the same codegen unit gives this order. That zero-sized box (`unit_box`, cfg `k0`),
the function `other_vectors`, the second state type and the unit count are build devices, not a claim about the node.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 8 referenced symbols: 3 equal body; 2 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `alloc::boxed::box_new_uninit` | `0x2b7b820` | alloc rustc 1.95.0 _RNvNtCslNYArtu3iFV_5alloc5boxed14box_new_uninit (RE-002-node115-part-vendored-crates-13-box-new-uninit) | different body: 70 bytes built, 44 in the node |
| `staking::Staking::is_active_validator` | `0x36c8430` | staking is_active_validator complete function (RE-009-i3928-staking-relocations-wave2-115) | different body: 81 bytes built, 838 in the node |

Panic locations in first-party files: the node names `l1/src/spot_meta.rs:119:33`, `l1/src/spot_meta.rs:590:25`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-spot-deployer-check-2/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-spot-deployer-check-2/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

# Number of an asset, with its round-trip test

- Component: assets; dependencies: none. Issues: #3908.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `a2b5583a3a`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (526 bytes, 514 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x46aae30` | 526 | main | `l1::spot_meta::number` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

**What the function does.** `fn(kind in rdi, index in rsi, meta in rdx) -> u32`: the number under which the API addresses an asset. Kind 0 is a perpetual, kind 1
a spot pair. It is the inverse of 0x46aac00 (number to asset, RE-004-i3908-b19-wire-asset-and-scaled-product) and has 28 call sites.

1. Spot pair: `meta.pairs[index]` (bounds check at `l1/src/spot_meta.rs:590:25`) gives the base token, and 0x3c087b0 on `meta + 0x48` tells whether that token is
   one side of an outcome. If so, the pair index becomes `100,000,000 + 10 * outcome + side`, computed with a saturating product and two clamped sums. If
   the lookup finds nothing or fails, the index stays.
2. Number: a perpetual below 10,000 keeps its index, others get `+ 100,000` (an overflow gives `u32::MAX`). A spot index below 100,000,000 gets `+ 10,000`, others stay.
3. The number must fit 32 bits, and splitting it again must give the same kind and index. This round trip is tested twice in a row. Every failure gives `u32::MAX`.

The split, as in 0x46aac00: from 100,000,000 on spot (unshifted), below 10,000 perpetual, below 110,000 spot (`- 10,000`), else perpetual (`- 100,000`).

**Observed**: constants, comparisons and their order, the double round trip, the call target and the panic location. **Inferred**: all names, and that the second test comes
from a caller of a checked conversion.

**What closed the open difference.** [RE-004-node115-m-assets-a](../RE-004-node115-m-assets-a/README.md) had 508 of 526 bytes. The node keeps tests that a direct model loses,
such as `number < 10,000` after `+ 10,000`. One property is needed: the split sits behind a second function that returns a `Result` or
`Option` although it never fails (returning the asset itself gives 438 bytes). In addition at least one of these two must hold: the callers take the value out before they compare it
(`from_number(n).ok().unwrap() == asset`), or the checked conversion takes the asset by reference (438 bytes without both). Comparing with `Some(asset)` alone does not change the code;
comparing the `Result` with `Ok(asset)` does (486 bytes). The pair was found by a search over 700 combinations of source spellings; five of them gave the node's code.

**Build devices**: the split is in a crate of its own, so that only ThinLTO inlines it; the rest is a library crate; `#[inline(never)]` on the compared function and on the outcome
lookup, whose body is a stand-in. The result is the same with 1, 4 and 16 codegen units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 2 referenced symbols: 1 different body; 1 equal body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<l1::outcomes::Outcomes>::side_of` | `0x3c087b0` | id map (IndexMap<u64, u64> at self+0) then row lookup (error 0x04); Ok(Some((id, (RE-007-i3916-risk-relocations-wave1) | different body: 23 bytes built, 338 in the node |

Panic locations in first-party files: the node names `l1/src/spot_meta.rs:590:25`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-asset-number/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-asset-number/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

# Pair index of a spot pair number

- Component: assets; dependencies: none. Issues: #3908.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `33d4aa2223`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (483 bytes, 446 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x46aa570` | 483 | main | `spot_numbers::spot_meta::pair_of_number::<spot_numbers::spot_meta::Pairs>` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

**What the function does** (offsets from the code). `fn(number: usize in rdi, meta: &SpotMeta in rsi) -> Option<usize>` in rax and rdx.

1. `number < 100,000,000`: the pair row `meta.pairs[number]` (vector at +0x00, stride 0x20) must exist. Its first word, the base token, goes with
   `meta + 0x48` to the token classifier 0x3c07600. Class 0 gives `Some(number)`, any other class `None`.
2. Otherwise `rest = number - 100,000,000`, `outcome = rest / 10`, `side = rest % 10`. Sides 2 to 9 give `None`.
3. `contains_key(&outcome)` in the index map at +0xd8 (buckets of 0xa0 bytes, key at +0x98). On a miss the function builds the error with tag 0xfc
   and drops it at once (0x46ec470), then returns `None`: a check that returns a `Result` whose error is thrown away.
4. A second lookup of the same key returns the outcome row. The side record (0x20 bytes, at row +0x00 or +0x20) holds the token index at +0x18.
5. `meta.tokens[token]` (vector at +0x18, stride 0x158) is unwrapped at `l1/src/spot_meta.rs:119:33`. If the pair list of the token (+0x50) has
   exactly one element, that element is the result, else `None`.

The callers 0x46aac00 (number to asset, matched before) and 0x2c6fa00 / 0x2c6fdb0 (name to asset) test the flag before they use the value.

**Observed**: constants, offsets, strides, both lookups, the error tag, the panic locations and the call targets. **Inferred**: all names, and that
number, outcome and side mean what the callers suggest.

**What closed the open difference.** [RE-004-spot-pair-115](../RE-004-spot-pair-115/README.md) had the function at 465 of 483 bytes: the node loads the
only pair behind `cmp rcx, 1; jne`, then computes the flag again with `cmp rcx, 1; sete`. Three source properties give that code together:

* The list helper returns an `Option` that its caller takes apart and builds again (`let pair = only_pair(..)?; Some(pair)`), and the helper is
  inlined by LLVM, not by rustc. LLVM then replaces the flag by the branch condition.
* The function that looks up the outcome takes the address of its own by-value parameter (`contains_key(&outcome)`). The end of that slot's
  lifetime keeps the exit block of the inlined function separate, so the flag is not merged with the flag of the first case and simplified away.
* The side is chosen by a `match` that returns a reference, which gives the byte offset 0 or 0x20 before the lookups.

**Build devices**: the model is a library crate of its own with four codegen units (public functions are then called through the GOT, as in the
node); a trait keeps the list helper generic, so that rustc's MIR inliner leaves it alone; `#[inline(never)]` on the function, on the classifier and
on the driver function; `users.rs` holds further users of the map and of the error's drop glue. The error enum is the layout model of
RE-004-i3908-b19-wire-asset-and-scaled-product (MIT, this repository) with one name changed. The classifier body is a sketch; the node's
0x3c07600 is matched in RE-010-node115-admission-spot-classes.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 6 referenced symbols: 4 equal body; 2 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<spot_numbers::err::L1Error>` | `0x46ec470` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 1412 bytes built, 842 in the node |
| `<spot_numbers::outcomes::Outcomes>::class_token` | `0x3c07600` | Asset metadata for action admission class_token at (RE-010-node115-admission-spot-classes) | different body: 417 bytes built, 416 in the node |

Panic locations in first-party files: the node names `l1/src/spot_meta.rs:119:33`; the harness has its own file and line there.

Panic locations in crates that the node builds from its own `z_vendor` copy (`indexmap/src/map.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-spot-numbers/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-spot-numbers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

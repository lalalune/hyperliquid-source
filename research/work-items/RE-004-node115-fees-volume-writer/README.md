# Volume and fee writer of a perpetual fill (0x44896f0)

- Component: ; dependencies: none. Issues: #3913 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `858cacd0eb`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 0 complete function of the node (0 bytes, 0 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |

Builds: `main` is `harness/Cargo.toml`, 8 units, flags `['--cfg', 'wl', '--cfg', 'wv']`.

**What the function does (observed in the node).** Arguments: the dex, the fill, one side (one byte) and the fee tracker. The fill holds two parties of 0x120 bytes, the asset at +0x248, the notional at +0x258, the date at +0x268 and the aggressor side at +0x274. A party holds the optional fee at +0x30 (tag 2 = none) and the user at +0xf8.

1. Two factors come from the dex. Without the block at +0x378 they are 1 and 0. With it, a set option at +0x408 gives factor 5.0 and mode 0; otherwise the asset is looked up in the IndexMap at +0x3c0 (rows of 0x30 bytes, factor +0, mode +8), a missing asset gives factor 1.0 and mode 1. Mode 3 gives (1, 0), mode 0 gives (0.1, 0.1 * min(factor, 1)), the others (1, min(factor, 1)).
2. Three amounts: notional * first factor, notional, notional * second factor, each times the rate at +0x4e0 (amounts above u64::MAX / 100 are not scaled, results are limited to i64::MAX / 100 and are not negative), divided by 10,000.
3. If the party has a fee: the first amount goes to `0x3c1a3f0` (credit of the user in the token at +0x58), a clone of the fee goes through `0x46a6860` (all amounts times 100) and the result to `0x3c1ae50`.
4. The row of the user (IndexMap at +0x60) gets the three amounts at +0x50, +0x58 and +0x60. The first amount is also added to one of the two lanes of the date in the window at +0x28 of the row: the second lane if the side is the aggressor.
5. The set of users at +0x110 follows the word at +0x20 of the row: the user is removed when it changed to 0 and inserted when it changed from 0.
6. For the second side the dex window at +0x2f8 gets the first two amounts in the lanes of the date.

**What the instructions showed about the source.** The clone reads the parts of the fee in the order gross, rebate, primary, splits, protocol, which is not the order in memory, so the compiler has sorted the fields. The address is cloned through a function body (zero, then `copy_from_slice`), as `fixed-hash` 0.8 does it; with a plain copy the address of the remainder is not computed before the rows are copied. The lookup of the factor is a function of the dex that returns an option of (mode, factor) in this order.

**Inferred.** All names; the meaning of the modes, of the word at +0x20 and of the option at +0x408; the types behind untouched fields. The bodies of the callees are taken from RE-004-node115-fees-distribution (ledger) or are written from the operand list (`scaled`); only the call sites count here unless a case below names them.

**Build devices.** Eight codegen units, one filler in each of the modules `ledger`, `volume` (cfg `wl`, `wv`) and `wei` that keeps them units of their own, second users of the maps and of the set, `#[inline(never)]` on the entry points, and a second crate (`outside`) with the overflow report, the global allocator and `finite_clamp`. In the same crate LLVM merges the two comparisons of `finite_clamp` into one of the absolute value. None of this is a claim about the node's own source.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 0 referenced symbols: . (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-fees-volume-writer/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-fees-volume-writer/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

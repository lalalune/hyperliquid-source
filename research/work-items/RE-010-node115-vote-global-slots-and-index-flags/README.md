# Priority slots of the gossip gas auction and a flag map applied to an index set

- Component: assets (`0x44da4f0`); orderbook (`0x420fe10`); dependencies: none. Part of #3912.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. ELF virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- No gate is requested.

**Result.** 2 complete functions of the node (1,271 bytes, 1,235 equal without masking) equal functions that unmodified rustc 1.95.0 emits for the independent source in `harness`. All bytes outside the relocation fields are equal.

| Node function | Component | Bytes | Equal without masking | Fields | Compiled function |
| --- | --- | ---: | ---: | ---: | --- |
| `0x44da4f0` | assets | 590 | 562 | 8 | `app::flags::merge_flags` |
| `0x420fe10` | orderbook | 681 | 673 | 2 | `app::slots::priority_slots` |

Builds: `main` is `harness/Cargo.toml`, package `app`, 16 units, opt-level 3, thin LTO, overflow checks, no further flags.

Two callees of the vote-global executors `0x28cd7a0`, `0x538cd30` and `0x5397b50`.

`0x420fe10` builds the rows of the gossip priority auction from (count, clock, duration in seconds, optional start price, token, ratio, minimum):

1. A count above 100 gives error 0x154. The start price is the optional value or the minimum; a start below the minimum gives error 0x155.
2. The duration is at most 172,800 seconds and is kept in milliseconds; zero becomes 111,600,000 ms. The bucket is the larger of 31,536,000,000 / duration and now / duration (the date type is reduced to milliseconds, not below zero). A zero ratio becomes 2.
3. It returns `count` rows of 80 bytes: a copy of the auction (no end price yet) and two empty optional IPv4 addresses.

`0x44da4f0` takes a map from index to bool by value and a `BTreeSet<usize>`: true inserts the index, false removes it.

Owners. `0x420fe10` is orderbook: the rows it builds are those of the priority auction whose serializers `0x420f710` and `0x420faf0` stand right before it and are registered there; the three executors are its only callers. `0x44da4f0` is assets: besides the executors, the matched assets functions `0x54c8710`, `0x54c8980` and `0x2bedcb0` call it. Both owners are inferences from callers and neighbours.

What decided the match:

- `0x420fe10`: the count is a `NonZeroUsize` (no test for an empty vector is left) and the rows come from `(0..count).map(|_| ..).collect()`; the auction is made once by a helper that is inlined, and copied per row.
- `0x44da4f0`: the map is a private enum of a small vector and a `BTreeMap` with one iterator type that matches the large case first; a `for` loop with an `if` gives the two calls.

Build devices, not claims about the node: three small crates and 16 units; an unused empty `String` in small functions, which keeps rustc from inlining them early; a second user of the map iterator (`walk`); the anchors that reach the functions through pointers. Names of types, crates and errors are inferred or invented; the error numbers are observed.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program with its CIE, and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Referenced symbols: 1 different body; 5 equal body; 2 not compiled by this harness; 1 static or table. "Equal body" means that the harness compiles the callee too and that it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::btree::map::IntoIter<usize, bool>>::dying_next` | `0x3907b70` | foundation: rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next | different body: 850 bytes built, 834 in the node |
| `_Unwind_Resume` | `0x63f0a50` | nothing | static or table |
| `_rjem_malloc` | `0x6355830` | foundation: tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_malloc | not compiled by this harness |
| `_rjem_sdallocx` | `0x635de30` | foundation: tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_sdallo | not compiled by this harness |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes. Field meanings rest on the callers and on the serializers named above, not on names in the node.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root with rustc 1.95.0 and its x86_64-unknown-linux-gnu standard library:

```sh
python3 -B research/work-items/RE-010-node115-vote-global-slots-and-index-flags/verify.py --rebuild --check
```

`verify.py --check` alone replays the stored bodies, runs the corruption controls and compares the registry rows. [offline.log](offline.log) is the output of the command above. `keep_objects.sh` stands for the linker: nothing is linked.

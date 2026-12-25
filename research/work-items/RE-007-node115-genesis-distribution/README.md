# Distribution of a genesis amount over the holders of a token (0x3bfd3c0)

- Component: risk; dependencies: none. Issues: #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `020952eb4f`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,916 bytes, 1,756 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3bfd3c0` | 1,916 | main | `spot::distribute` |

Builds: `main` is `harness/Cargo.toml`, 6 units.

`0x3bfd3c0` (1,916 bytes) gives the holders of an existing token their shares of a new amount. Its callers `0x3bfaec0` and `0x3bfb650` are not rebuilt.

Observed in the bytes. Arguments: result slot, vector of 0x20-byte rows (amount at +0x18), amount to distribute, smallest share, and an f64 factor. In order:

* the rows are sorted by falling amount (stable sort: insertion sort up to 20 rows, else `0x36ed760`) and added up; an overflow of this sum counts as zero, and a zero sum gives tag 0x109 with "total balance of token is zero";
* `0x3d5e540` (matched elsewhere) turns the rows into shares in place; it gets the addresses of the amount, the sum, the smallest share and a running total;
* no row left: tag 0x109, "no user has wei after distributing";
* shares below or equal to the amount in total: the difference is added to the first row; an overflow gives tag 0xc3;
* shares above the amount: each row in turn is lowered by the smaller of the remainder and row * factor, until the remainder is zero. A factor outside 0..=1.01 lowers nothing. A remainder at the end gives tag 0x109, "could not distribute remainder=..";
* the rows are added up again. Unless the sum is `Some(amount)` the result is tag 0x109 with "BUG: distributing to existing token final_allocation_check=..". Success has tag 0x1a2.

Products are made in f64 and turned back into u64 with a clamp to 0..=u64::MAX (0 for values that are not finite). The subtractions call `0x4524e40` and give 0 when they would go below zero.

Inferred: all names, and that the 24 bytes before the amount are a 20-byte address and padding (a caller collects such rows with `0x3d72aa0`); the bytes of this function are the same for three u64. The collector closure is written from the texts and constants of `0x3d5e540`, but its compiled body is not equal to that function and is not registered here.

What the match shows: both sums use one helper, a `for` loop with `?`. With `try_fold` in the second sum the body has the right length, and only two registers of the lowering loop are swapped.

Build devices (not claims about the node): 6 codegen units in every crate (2 to 5, 7, 8, 12 and 16 give 1,670 bytes); the function is private and has one direct caller, `caller`; quantity type, lazy static and function are in three library crates; `overflow_event` and the error type are stand-ins with the right signature, size and drop glue.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 15 referenced symbols: 6 equal body; 4 different body; 2 static or table; 2 not compiled by this harness; 1 same length. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<qtys::Wei as core::fmt::Display>::fmt` | `0x434eaa0` | Quantity formatter writing Wei(value) for a u64 newtype: the name is a runtime s (RE-002-i11389-qty-debug-fmt) | different body: 51 bytes built, 142 in the node |
| `core::ptr::drop_in_place<spot::RiskError>` | `0x3d57b80` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 106 bytes built, 842 in the node |
| `core::slice::sort::stable::driftsort_main` | `0x36ed760` | core (rustc-1.95.0-sysroot) _ZN4core5slice4sort6stable14driftsort_main17h5369663 (RE-002-node115-hashbrown-wave20-drift-link) | same length, 53 fixed bytes differ |
| `qtys::overflow_event` | `0x4524e40` | foundation overflow_event::overflow_event (RE-001-node115-overflow-event-identit (RE-001-node115-overflow-event-identity) | different body: 16 bytes built, 369 in the node |
| `alloc::vec::in_place_collect::from_iter_in_place` | `0x3d5e540` | Spot pro rata allocation with prefix retention on overflow (RE-007-risk-pools-115) | different body: 152 bytes built, 727 in the node |

Panic locations in first-party files: the node names `l1/src/qtys/impl_wei.rs:6:1`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-genesis-distribution/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-genesis-distribution/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

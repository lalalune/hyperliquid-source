# Account state rows of the state reporter: two comparisons, the row clone and the row walk

- Component: foundation; dependencies: none. Part of #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `f586c0a2dd`.
- Claim status: observation for bytes, unwind data and call destinations; inference for type and field names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (2,771 bytes, 2,691 equal without masking; 3 of them, 2,220 bytes, are new windows) equal functions that rustc 1.95.0 emits for the harness in this packet, all from one build. The source is independent code; type and function names in it are descriptive.

| Node function | Bytes | What it is |
| --- | ---: | --- |
| `0x4e00f10` | 847 | comparison of two slices of position rows (144 bytes each) |
| `0x50fc160` | 511 | comparison of two account states (112 bytes each); ends with a jump to the function above |
| `0x5b431e0` | 551 | clone of a vector of position rows (window already registered by [state-part-clones](../RE-010-i11390-state-part-clones/README.md); not registered again) |
| `0x4fea6a0` | 862 | `next` of a flattened linked list of vectors of (address, account state), 136 bytes per row |

The callers are the four entry points of the account state reporter: `0x50fd0e0` (one account), `0x50fc360` (two), `0x50fde50` (a slice) and `0x50feba0` (all). They compare a fresh state with the last reported one, and clone and report it when it differs.

## Observations

- Every number is compared by the sign-aware order of its bits (`x < 0 ? !x : x | 1 << 63`), not by the IEEE rule. So -0 differs from 0, and a NaN equals the same NaN.
- `0x50fc160` compares ten numbers at 0x18 to 0x60 and then the position vector at 0. The eight bytes at 0x68 are copied with the state but not compared: a state that differs only there is not reported again.
- Fields of a position row in the order in which `0x4e00f10` compares them. Offsets are of the row.

| Order | Offset | Kind | Name in the harness |
| ---: | --- | --- | --- |
| 1 | 0x20 | string | `coin` |
| 2 | 0x48 | number | `szi` |
| 3 | 0x38 | enum: tag, `u32` at 0x3c, number at 0x40 when the tag is 1 | `leverage` |
| 4 | 0x00 | optional number | `entry_px` |
| 5, 6, 7 | 0x50, 0x58, 0x60 | numbers | `position_value`, `unrealized_pnl`, `return_on_equity` |
| 8 | 0x10 | optional number | `liquidation_px` |
| 9 | 0x68 | number | `margin_used` |
| 10 | 0x88 | byte | `max_leverage` |
| 11 | 0x70, 0x78, 0x80 | three numbers | `cum_funding` |

## What decides the form (inferred from the builds in forms.log)

- The fields in the order of the reporter's JSON records ([account-state-reports](../RE-007-i3916-account-state-reports/README.md)) and rustc's own layout give all offsets. The structs are not `repr(C)`.
- `max_leverage` is not a plain `u8` field with a derived comparison. `derive(PartialEq)` compares fields of a primitive type first, which gives 848 bytes; a type of its own gives the node's order.
- The state comparison loads both sides of the last number before it converts them. A comparison of two tuples of references does this; the same fields joined by `&&` give 511 bytes with that one load elsewhere. Other sources with the same effect are possible.

## Harness and build devices

`harness/rows` builds states in parallel with rayon 1.10.0 and keeps those that differ from the previous one. Its four instances of `changed` stand for the four callers. They are not a model of the reporter.
Devices, not claims about the node: 16 codegen units for `rows` (the setting is unset for every other crate), and several callers, which keep the compared functions from being inlined.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node, each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Referenced functions and how far their identity is shown (`referents` in `records.json`):

| Function | Node address | Basis |
| --- | --- | --- |
| raw_vec::handle_error | `0x141e264` | equal body |
| slice comparison of position rows | `0x4e00f10` | equal body |
| drop glue of an optional state row | `0x50eef30` | equal body |
| vec::IntoIter::drop for state rows | `0x59ce240` | equal body |
| drop glue of the position vector | `0x5b28850` | equal body |
| _rjem_malloc | `0x6355830` | not compiled by this harness |
| _rjem_sdallocx | `0x635de30` | not compiled by this harness |
| _Unwind_Resume | `0x63f0a50` | static or table |
| bcmp | `bcmp` | import |
| memcpy | `memcpy` | import |

"equal body" means that the harness compiles the callee too and it equals the node function outside its own fields. The others are tied to the node only by their place in the caller.

## Limits and unknowns

- The four callers are not matched and not claimed. Their registered callees and the functions here are known; their own code is open.
- Names are inferred. The bytes do not show which field a number is, only its place in the order.
- `0x50fc160` and `0x4e00f10` have no source path of their own. Their component follows from their callers, which are in the owned inventory of this component.
- The meaning of the eight bytes at 0x68 of the state is not shown here; the harness calls them `time`.
- `verify.py` is an unchanged copy of the one in [hinted-optional-rows](../RE-001-node115-l1map-hinted-optional-rows/README.md).

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (all dependencies are in the repository):

```sh
python3 -B research/work-items/RE-001-node115-account-state-rows/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the command above.

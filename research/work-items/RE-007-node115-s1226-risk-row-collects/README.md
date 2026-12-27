# Copy of the rows with a pair of orders and list of the position rows

- Component: risk (`0x2321a30`, `0x5b87d90`); dependencies: none. Part of #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. ELF virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for all names and types, which come from the harness.
- No gate is requested.

**Result.** 2 complete functions of the node (1,671 bytes, 1,607 equal without masking) equal functions that unmodified rustc 1.95.0 emits for the independent source in `harness`. All bytes outside the relocation fields, the unwind programs and the exception tables are equal.

| Node function | Bytes | Equal without masking | Fields | Compiled function | Build |
| --- | ---: | ---: | ---: | --- | --- |
| `0x2321a30` | 705 | 675 | 8 | `<Vec<rows::Row> as Clone>::clone` | `rows`, 2 units |
| `0x5b87d90` | 966 | 932 | 10 | `<Vec<positions::AssetPosition> as SpecFromIterNested<..>>::from_iter` | `positions`, 16 units |

Both builds: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, no further flags.

## What the functions do

- `0x2321a30` copies a list of rows of 0x278 bytes. A row starts with a pair of orders of 0x120 bytes, each with owned parts, so the pair is cloned order by order (`0x296d3c0`, twice). The remaining fields are plain: numbers at `+0x240` and `+0x248`, two words at `+0x250`, one at `+0x260`, three 32-bit words at `+0x268` and a flag at `+0x274`. Its only direct call is at `0x276d52d`.
- `0x5b87d90` walks a map from asset to position and collects the output rows (0x90 bytes) of all positions that `find_map` (`0x54400d0`) selects: those with a size other than zero. The first row allocates room for four. Its only direct call is at `0x4d53d3a`.

What decided the matches:

- The order type is that of RE-005-node115-order-row-pairs. With opaque stand-ins the copy also matches, but not the clone of the order that it calls; with the real rows and two units both do.
- The rows of `0x5b87d90` pass a `map` after the `filter_map` that adds a field without a size. Without it the compiler moves each row once instead of twice and the function has 521 bytes. A one-variant enum is my choice for the field; what it stands for is not known.
- `find_map` has the body of the standard one, but is written out in the iterator without `#[inline]`. The node keeps it out of line with two calls; the standard one is inlined in a program of this size (2,156 bytes). This is a build device, not a claim that the node overrides the method.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program with its CIE, and the exception table. Every field is resolved in the node and each reference must reach one address per symbol. `cases.json` holds the bindings, `records.json` every field.

| Symbol | Node address | Harness body |
| --- | --- | --- |
| clone of one order of a pair (`Map<Cloned<Iter<Order>>>::next_unchecked`) | `0x296d3c0` | equal body (1,022 bytes) |
| `find_map` over the positions | `0x54400d0` | equal body (372 bytes) |
| `drop_in_place::<Vec<AssetPosition>>` | `0x5b28850` | equal body (127 bytes) |
| `RawVecInner::reserve::do_reserve_and_handle` | `0x5963a10` | equal body (142 bytes) |
| `alloc::raw_vec::handle_error` | `0x141e264` | equal body |
| `drop_in_place::<Vec<Row>>` | `0x22ff590` | **different body**: 39 bytes built, 101 in the node |
| `drop_in_place::<array::Guard<Order>>` | `0x22ff600` | **different body**: 74 bytes built, 110 in the node |
| `_rjem_malloc`, `_rjem_sdallocx`, `memcpy`, `_Unwind_Resume` | `0x6355830`, `0x635de30`, import, `0x63f0a50` | not compiled by this harness |

Open operands: the two drop functions that `0x2321a30` calls only on unwind. The node inlines the drop of a row into them, this build calls it. `0x22ff590` equals the drop of the same row list when the source is split into more units, but then the copy itself has another body.

`0x54400d0` calls the row builder `0x514d080`; here `position_row` stands for it and does nothing useful.

## Limits

- One compiled body can fit several element types; the type arguments are an example that compiles to these bytes. Names are those of the harness, not of the node.
- Second users of the rows (`swapped`, `tagged_copy`, `sides`, `singles`, `doubles`) only shape the units.

## Reproduce

From the repository root with rustc 1.95.0 and its x86_64-unknown-linux-gnu standard library:

```sh
python3 -B research/work-items/RE-007-node115-s1226-risk-row-collects/verify.py --rebuild --check
```

`verify.py --check` alone replays the stored bodies, runs the corruption controls and compares the registry rows. [offline.log](offline.log) is the output of the command above. `keep_objects.sh` stands for the linker: nothing is linked.

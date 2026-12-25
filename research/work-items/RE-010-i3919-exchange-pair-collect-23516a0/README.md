# Collector of validated child pairs (0x23516a0)

- Task: RE-010, issue #3919 (exchange orchestration). Component: exchange; dependencies: rust-alloc.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `ac4e0fb989`.
- Claim status: observation for bytes, unwind data and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (695 bytes, 653 equal without masking) equals the function that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts and weight functions are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x23516a0` | 695 | main | `<Vec<wide::Pair> as SpecFromIter<_, GenericShunt<Map<slice::Iter<wide::Pair>, _>, Result<Infallible, wide::Error>>>>::from_iter` |

Builds: `main` is `harness/Cargo.toml`, 6 units.

0x23516a0 (0x23516a0..0x2351957) is the `Vec` collector inside `Result<Vec<_>, _>: FromIterator` for the child list of the question path of
[OutcomeDeploy](../RE-010-node115-outcome-handlers/README.md). Its only direct caller is `try_process` 0x27858c0 (call at 0x27858f6, already
matched as `node115-i3919-w2-exchange-27858c0`), and it calls the child validation `Map::try_fold` 0x294e680 twice
([RE-010-i3919-exchange-child-fold](../RE-010-i3919-exchange-child-fold/README.md)). The chain 0x2c5fa80 -> 0x27858c0 -> 0x23516a0 -> 0x294e680
is the one recorded in that packet.

Observed in the node:

- The iterator arrives by reference as three words (slice cursor, end, residual pointer); the residual pointer is passed to every `try_fold` call
  together with a pointer to a zero-sized fold closure.
- `try_fold` returns the 48-byte item through its result slot. The first word is the item's first `String` capacity; 0x8000000000000001 ends the
  iteration and 0x8000000000000000 marks a stored error, so both niches give `None`.
- First allocation of four items (`_rjem_malloc(0xc0)`), failure through `handle_error(8, 0xc0)` (0x141e264). Growth through `do_reserve_and_handle`
  0x231e050 with (additional 1, alignment 8, size 0x30).
- The landing pad after a failed first allocation frees the two `String` buffers of the first item inline. The in-loop pad calls the item
  destructor 0x22f9b50, and the outer pad calls the `Vec` destructor 0x22fe060.

What decided the match: rustc 1.95.0 gives three shapes for this collector, depending on which units hold `alloc::vec`, `alloc::raw_vec`,
`core::iter::adapters` (`GenericShunt`, `try_process`) and `core::iter::adapters::map` (`Map::try_fold`):

- everything in one unit: the collector is inlined into `try_process` (870 to 967 bytes);
- `Map::try_fold` in the unit of `GenericShunt`: `try_fold` is inlined into `GenericShunt::next`, which stays out of line (442 bytes);
- all four in separate units: `next` is inlined at ThinLTO and `RawVecInner::try_allocate_in` is too, which leaves extra 48-byte copies (730 bytes).

The node's form appears when `alloc::raw_vec` is merged into the unit of `alloc::vec` while the two iterator modules stay apart. Then
`try_allocate_in` is inlined before the link (695 bytes). The harness gets this merge with 6 units after weighing the two iterator units with
local instances (`pump.rs`). Without the `grow` users of the raw vector the build gives 682 bytes: `do_reserve_and_handle` loses its size and
alignment arguments.

Build devices, no claim about the node: 6 codegen units; weights (`Weight` for `vec::IntoIter`, one function in `wide`); `Glue`, `others`
and `grow` from [RE-010-i3919-exchange-filter-collect-2354670](../RE-010-i3919-exchange-filter-collect-2354670/README.md); `pump.rs`
(`Map` and `GenericShunt` instances with local closures); `#[inline(never)]`. The child validation is the one of the child-fold packet: two
`String`s, checked against 100 and 3000 bytes, error tag 0x158. Here `Pair` holds the two `String`s directly. The child-fold packet wraps each
one in a newtype, and both forms give the same collector bytes. The error destructor is a stand-in, and that is why this harness does not
claim 0x294e680 itself (the child-fold packet does).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 8 referenced symbols: 4 equal body; 1 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`.)

| Symbol | Node address | Harness body |
| --- | --- | --- |
| `<Map<slice::Iter<Pair>, _> as Iterator>::try_fold` | `0x294e680` | equal body |
| `drop_in_place::<wide::Pair>` | `0x22f9b50` | equal body |
| `drop_in_place::<Vec<wide::Pair>>` | `0x22fe060` | equal body |
| `alloc::raw_vec::handle_error` | `0x141e264` | equal body |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | different body: 127 bytes built, 142 in the node (the same binding as RE-010-i3919-exchange-filter-collect-2354670) |
| `_rjem_malloc`, `_rjem_sdallocx` | `0x6355830`, `0x635de30` | allocator, through the GOT |
| `_Unwind_Resume` | `0x63f0a50` | PLT |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The twins 0x5b8fed0 and 0x5ba37b0 (679 bytes each, callers 0x50f9330 and 0x50f9cc0, `try_fold` 0x543e780) are the same collector in another
  unit layout. Their items are moved as six words, and their first pad calls the item destructor 0x5b0a230. They are not matched here: with
  these devices the harness gives 695 or 730 bytes for them.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-i3919-exchange-pair-collect-23516a0/harness/Cargo.toml
python3 -B research/work-items/RE-010-i3919-exchange-pair-collect-23516a0/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

# Collector of perpetual markets into an ordered set (0x22b9fe0)

- Task: RE-010, issue #3919 (exchange orchestration). Component: exchange; dependencies: rust-alloc.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `5435447622`.
- Claim status: observation for bytes, unwind data and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (932 bytes, 876 equal without masking) equals the function that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts, weight functions and the upstream crate are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x22b9fe0` | 932 | main | `<BTreeSet<usize> as FromIterator<usize>>::from_iter::<GenericShunt<Map<vec::IntoIter<u32>, _>, Result<Infallible, wide::Error>>>` |

Builds: `main` is `harness/Cargo.toml`, 7 units.

0x22b9fe0 (0x22b9fe0..0x22ba384) is the 932-byte collector that
[RE-001-node115-perp-asset-fold](../RE-001-node115-perp-asset-fold/README.md) left open ("Next recover the 932-byte collector including its
sort call and cleanup"). Its only direct caller is `try_process` 0x2784e50 (call at 0x2784e94, window
`node115-fp-dex-registry-btreeset-key-collect-direct-2784e50`). It calls the step `vec::IntoIter<u32>::try_fold` 0x2706300 of that packet.

Observed in the node:

- The iterator arrives by reference as seven words and is copied to the frame: the `vec::IntoIter<u32>` (four words), the map closure
  (+0x20, two words) and the residual pointer (+0x30). Each step gets the iterator and a pointer to three words: the zero-sized fold
  closure, the residual pointer and the map closure. It returns a flag in `al` and the market index in `rdx`.
- `BTreeSet::from_iter` collects into a `Vec<usize>` first: four items (`_rjem_malloc(0x20)`) and growth through `do_reserve_and_handle`
  0x231e050 (additional 1, alignment 8, size 8).
- After the loop the items are sorted by `driftsort_main` 0x3703d70, called through the GOT slot 0x64e4de8,
  and the set is built by `BTreeMap::bulk_build_from_sorted_iter` 0x243c4f0.

What decided the match: the source is `markets` of the perp-asset-fold probe on the error, table and resolver stand-ins of
[RE-010-node115-asset-key-try-fold](../RE-010-node115-asset-key-try-fold/keys.rs), placed in the unit layout of
[RE-010-i3919-exchange-pair-collect-23516a0](../RE-010-i3919-exchange-pair-collect-23516a0/README.md). Two further devices are needed:

- The node reaches the sort through the GOT, so the sort of `usize` must be an instance of an upstream crate. `harness/base` instantiates it
  (`upstream_sort`), as RE-010-i3919-exchange-l1map-try-collect-outlined does for its row sort. Without it the call is direct.
- 7 units. With 5 and 8 units this symbol is 480 bytes (the `Vec` collector stays out of line). With 4 and 6 units the build emits no function
  with this symbol. Before the upstream sort was added, 6 units gave 906 bytes, with a direct sort call and a swapped register pair.

Build devices, no claim about the node: 7 codegen units; the upstream crate `harness/base`; weights (`Weight` for `vec::IntoIter`, one
function in `wide`); `Glue`, `others` and `grow` from
[RE-010-i3919-exchange-filter-collect-2354670](../RE-010-i3919-exchange-filter-collect-2354670/README.md); `pump.rs`; `#[inline(never)]`.
The 0x1a2-tag error, the `Ex` tables, `Market` and the external `resolve` are stand-ins.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 8 referenced symbols: 4 equal body; 1 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`.)

| Symbol | Node address | Harness body |
| --- | --- | --- |
| `<vec::IntoIter<u32> as Iterator>::try_fold` (step of `markets`) | `0x2706300` | equal body |
| `BTreeMap<usize, SetValZST>::bulk_build_from_sorted_iter` | `0x243c4f0` | equal body |
| `core::slice::sort::stable::driftsort_main` (upstream instance, through the GOT) | `0x3703d70` | equal body |
| `alloc::raw_vec::handle_error` | `0x141e264` | equal body |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | different body: 127 bytes built, 142 in the node (the same binding as RE-010-i3919-exchange-filter-collect-2354670) |
| `_rjem_malloc`, `_rjem_sdallocx` | `0x6355830`, `0x635de30` | allocator, through the GOT |
| `_Unwind_Resume` | `0x63f0a50` | PLT |

## Limits

- One compiled body can fit several element and error types, so the type arguments are only an example that compiles to these bytes.
- That the GOT slot is the node's call path is observed. Which upstream crate holds the node's sort instance is not established.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-i3919-exchange-asset-set-collect-22b9fe0/harness/Cargo.toml
python3 -B research/work-items/RE-010-i3919-exchange-asset-set-collect-22b9fe0/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

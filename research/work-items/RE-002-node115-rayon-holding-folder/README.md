# node #115: folder of the per-user dex holdings collect (rayon filter_map)

- Component: foundation; dependencies: vendored-crates. Issues: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `53ed4e4275`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (552 bytes, 520 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x24e57b0` | 552 | main | `<rayon::iter::filter_map::FilterMapFolder<rayon::iter::extend::ListVecFolder<(user_state::User, alloc::vec::Vec<(usize, u64)>)>, rayon_user_rows::rows` |

Builds: `main` is `harness/Cargo.toml`, 3 units, flags `['--cfg=d9', '--cfg=d11', '--cfg=d12', '--cfg=d14', '--cfg=d16', '--cfg=d17', '--cfg=f0', '--cfg=f1', '--cfg=f3', '--cfg=f7', '--cfg=g0', '--cfg=g1', '--cfg=w3']`.

`0x24e57b0` is `FilterMapFolder<ListVecFolder<(User, Vec<(usize, u64)>)>, F>::consume_iter` of rayon 1.10.0 over the 96-byte buckets of an
IndexMap: 20-byte key at +0x48, 64-byte value at +0x08 with a mode byte at +0x44 of the bucket.

Observed in the node code, per bucket:

- The filter closure holds one reference. It leads to three references: a block of switches (bytes at +0x148 and +0x149), a `Vec` with
  0x510-byte rows and one more value that is only passed on.
- The user is copied first. For mode 4 the byte at +0x148 decides; for the other modes the row is skipped if the byte at +0x149 is set or the mode is below 2.
- `0x235b080` then collects `(usize, u64)` pairs over the 0x510-byte rows. An empty list is freed and the user is left out; otherwise
  `(user, list)` (48 bytes) is pushed, growing through the shared `RawVec::grow_one`.

What the source needed: `self.standard || mode < C` in this order (the other order gives two branches where the node has `setb; or`), the two
references bound before the iterator is built, `then_some` for the non-empty list, and the pair made in a second `map` from the original key.

Inferred: all names, the meaning of the mode and of the two switches. `holding` is a stand-in with an opaque body for the first argument of the inner iterator;
the inner collect is compared only through its address. The other functions of the harness, the `--cfg` parts (weights, fillers, further users of the list
helpers) and the unit count are build devices that steer inlining. They say nothing about the node.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 6 referenced symbols: 2 equal body; 2 different body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::vec::Vec<(usize, u64)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<(u` | `0x235b080` | assets dex holdings Vec<(usize, u64)>::from_iter of dexes.iter().filter_map(hold (RE-010-node115-holding-collect) | different body: 422 bytes built, 496 in the node |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x5962540` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17h3 (RE-002-node115-vecdeque-growth-link) | different body: 43 bytes built, 100 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-rayon-holding-folder/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-rayon-holding-folder/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

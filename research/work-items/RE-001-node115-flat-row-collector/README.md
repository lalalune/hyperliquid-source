# Collector of 112-byte rows over a flat map (0x23788c0)

- Component: foundation; dependencies: rust-alloc. Issues: #3906 #3919 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `1b0db5a579`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,247 bytes, 1,183 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x23788c0` | 1,247 | main | `<alloc::vec::Vec<node115_flat_row_collector::wide::Row> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<node115_flat_row_collector::wide::Row` |

Builds: `main` is `harness/Cargo.toml`, 3 units.

0x23788c0 (1,247 bytes) is `Vec::from_iter` over `flat_map` of a `vec::IntoIter` of 8-byte items, where every item yields a vector of 112-byte rows. Its only caller is 0x2bdf8f0 (call at 0x2be472f).

Observed: `FlatMap::next` 0x22b40c0 is called twice (first row, loop); output stride 0x70, alignment 8; growth through 0x231e050; the iterator's drop glue is 0x23085b0. The names, the contents of the rows,
the captures of the closure and the function that makes the rows are stand-ins.

What decided the match: the node keeps the allocation-failure branch in line (`test rax,rax; jne; mov edi,8; ..; jmp <handle_error call>`). This needs `RawVecInner::try_allocate_in` to be private to the codegen unit of
`from_iter` with `RawVecInner::with_capacity_in` as its only caller, and `with_capacity_in` to be used with several alignments there. LLVM then inlines the former into the latter while the alignment is still an
argument, and the pointer stays a pointer; with a constant alignment it goes through an integer and the branch moves to the end.

Build devices, no claim about the node: 3 codegen units; weights (`Weight` for `vec::IntoIter`, one function in `wide`); `Glue`, a method on `Vec<Mark>` that uses the inline library items of the raw vector's module, so
that rustc merges that module into the unit of `alloc::vec`; collectors of three other row layouts (`others`); growth of two other layouts (`grow`); `#[inline(never)]`.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 7 referenced symbols: 2 equal body; 2 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 127 bytes built, 142 in the node |
| `<core::iter::adapters::flatten::FlatMap<alloc::vec::into_iter::IntoIter<usize>, alloc::vec` | `0x22b40c0` | same compiled body as node115-abci-begin-next-5ace710, but 5 of 26 callee/data r (RE-001-node115-exact-copy-registration) | different body: 624 bytes built, 1267 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-flat-row-collector/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-flat-row-collector/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.

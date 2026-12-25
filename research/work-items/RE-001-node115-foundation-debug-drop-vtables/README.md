# RE-001 #3906: 13 `dyn Debug` vtables with drop glue that foundation code references, compared with compiled ones

- Component: `foundation` (issue #3906), data closure. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. Addresses are ELF virtual addresses.
- Claim status: observation for the size and align words and the relocation layout of each vtable. Inference for the
  trait and both slot identities, taken from the registered code windows the drop and method words point at, and for
  the owner, taken from the method window. Registers 13 `.data.rel.ro` data windows (416 bytes, 26 relocation words).
  No code window, denominator or gate change. Partial: the data closure stays open.

## Method

`Result::unwrap` and `expect` pass the error to `core::result::unwrap_failed` as `&dyn Debug`. That vtable is 32 bytes:
`drop_in_place::<E>`, size, align and `<E as Debug>::fmt` (`Debug` has one method and no supertrait). The
[foundation data closure](../RE-001-node115-foundation-data-closure/README.md) lists such objects as open
"pointer and word" rows, because the drop word is relocated.

The [crate](crate/src/main.rs) (rustc 1.95.0, ThinLTO, 16 codegen units, v0 mangling, no dependencies) unwraps
`Result<u64, E>` for four layout stand-ins `D8`, `D16`, `D24`, `D40` (`[u64; N]` with a `Drop` impl and a `Debug`
impl). [rebuild.log](rebuild.log) rebuilds `ours.elf` in a fresh target directory to the same SHA-256.

`vtables.py --write` snapshots into [targets.tsv](targets.tsv) every open "pointer and word" row whose word at +0
relocates to the start of a registered code window, whose word at +24 relocates to the start of a registered code window
whose label names `Debug` (and not "unmatched"), and that no other data window overlaps. A row pairs with the rebuilt
vtable of the same size and align when its size and align words are equal, both slot words are zero-filled, and its
only dynamic relocations in the 32 bytes are `R_X86_64_RELATIVE` at +0 and +24 with those window starts as addends
(values from the #115 `.rela.dyn`). The drop and method bodies are not compared here.

## Result: 13 vtables pair, none refused

[offline.log](offline.log) lists every row. By size: 8 bytes 8 (7 `anyhow::Error`, method 0x1457040, each with its
own `drop_in_place` copy; 1 `std::io::Error`), 16 bytes 1 (rayon `ThreadPoolBuildError`), 24 bytes 2 (an `Option<T>`
Debug, an `Eip712Error` Debug copy), 40 bytes 2 (ethers-signers `WalletError`, native-tls `Error`).
Owners, from the method window: foundation 6, node-runtime 7 (the 7 `anyhow::Error` vtables, whose method window
`node115-cli-dep-runtime-result-1457040` is node-runtime). All 13 carry a dependency tag from the method window
(vendored-crates 11, rust-core 1, rust-std 1), so none is first-party credit.

## Unknowns

- The owner rule follows the method window, as in
  [RE-001-node115-foundation-single-slot-vtables](../RE-001-node115-foundation-single-slot-vtables/README.md). The
  code that references these vtables is foundation code (closure rows); if the method windows move, these move too.
- The other 14 open "pointer and word" rows are not `dyn Debug` vtables (task, future and closure vtables with more
  slots, or `&str` records) and are left open.

## Reproduce

```sh
(cd research/work-items/RE-001-node115-foundation-debug-drop-vtables/crate && cargo build --release --offline --locked)
python3 research/work-items/RE-001-node115-foundation-debug-drop-vtables/vtables.py
python3 tools/run_tests.py --only tests/test_foundation_debug_drop_vtables_115.py
```

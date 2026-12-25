# RE-001 #3906: 19 `dyn FnMut(&OnceState)` vtables of `Once` initialisers that foundation code references

- Component: `foundation` (issue #3906), data closure. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. Addresses are ELF virtual addresses.
- Claim status: observation for the 24 header bytes and the relocation layout of each vtable. Inference for the
  method identities, taken from the labels of the registered code windows the two method words point at, and for the
  owner, taken from the `call_mut` window's component. Registers 19 `.data.rel.ro` data windows (760 bytes). No code
  window, denominator or gate change. Partial: the data closure stays open.

## Method

`Once::call_once`, `Once::call_once_force` and `LazyLock::force` pass the `Once` queue a closure that captures
`&mut Option<F>` as `&mut dyn FnMut(&OnceState)`. Its vtable is 40 bytes: null drop, size 8, align 8, the
`FnOnce::call_once` vtable shim and `call_mut`. The [crate](crate/src/main.rs) (rustc 1.95.0, ThinLTO, 16 codegen
units, v0 mangling) builds one `Once::call_once` and one `LazyLock::force`; both rebuilt vtables have the same 40 bytes
([offline.log](offline.log), `rebuilt` lines), and [rebuild.log](rebuild.log) rebuilds `ours.elf` in a fresh target
directory to the same SHA-256.

`vtables.py --write` snapshots into [targets.tsv](targets.tsv) every open vtable-shaped target of the
[foundation data closure](../RE-001-node115-foundation-data-closure/README.md) whose words at +24 and +32 relocate to
the starts of registered code windows labelled `Once`, `FnOnce` or `call_once` (not "unmatched"), where no other data
window overlaps the 40 bytes. A row pairs when its 24 header bytes equal the rebuilt ones, both method words are
zero-filled, and its only dynamic relocations in the 40 bytes are `R_X86_64_RELATIVE` at +24 and +32 with those
window starts as addends (values from the #115 `.rela.dyn`). Method bodies are not compared here.

## Result: 19 vtables pair, none refused

Owners from the `call_mut` window: foundation 18 (all tagged `rust-std` by their slot windows), constants 1
(`LazyLock<StaticConfig>`, `0x6411220`). Two pairs of node vtables share both slots (`0x63fdae8`/`0x63fdb88`).

## Not covered

The data closure keeps 10 vtable-shaped targets: two `serde_core::format::Buf` `fmt::Write` vtables (`0x6432770`,
`0x64a0cc0`), `0x64a17f0` (slot label names no trait), `0x63ffe60` (refused by
[RE-001-node115-foundation-single-slot-vtables](../RE-001-node115-foundation-single-slot-vtables/README.md)), and
targets whose slots lie in unregistered code.

## Reproduce

```sh
(cd research/work-items/RE-001-node115-foundation-once-vtables/crate && cargo build --release --offline --locked)
python3 research/work-items/RE-001-node115-foundation-once-vtables/vtables.py
python3 tools/run_tests.py --only tests/test_foundation_once_vtables_115.py
```

Revision 2026-12-23: `--write` after the data-closure refresh adds 0x63f8d70, 0x63fdb10, 0x63fdbb0 and 0x63fef78,
whose slot windows (`call_once_force` closures of `LazyLock::force`) were registered after the first snapshot (15 -> 19).

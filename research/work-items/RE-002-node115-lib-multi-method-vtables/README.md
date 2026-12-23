# RE-002 · multi-slot alloc/std trait-object vtables in node #115

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue #11390.

## Claim

110 new `.data.rel.ro` data windows, 4,848 bytes, are trait-object vtables of five library impls:

| Vtable | Size | New | Dependency |
| --- | ---: | ---: | --- |
| `<std::io::Error as core::fmt::Debug>` | 32 B | 29 | rust-std |
| `<std::io::Error as core::fmt::Display>` | 32 B | 13 | rust-std |
| `<alloc::string::String as core::fmt::Write>` | 48 B | 48 | rust-alloc |
| `<StringError as core::fmt::Display>` | 32 B | 10 | rust-alloc |
| `<StringError as core::error::Error>` | 88 B | 10 | rust-alloc |

`StringError` is the private type that `impl From<String> for Box<dyn Error + Send + Sync>` boxes.
The Error vtable slot at offset 40 is the Display supertrait vtable (trait upcasting); each one points at a Display vtable of this packet.

For each window:

* Relocation offsets and every non-pointer word (size, align) equal a vtable rustc 1.95.0 emits in [probe.o](probe.o) or [probe-cgu1.o](probe-cgu1.o).
  [probe.rs](probe.rs) and [build.sh](build.sh) give the build: staticlib, thin LTO, 2 codegen units, opt-level 3, and a
  `#[global_allocator]` stand-in that calls `_rjem_sdallocx` with the tikv-jemallocator flags. The rebuild is byte-identical.
  [probe-cgu1.o](probe-cgu1.o) is the second codegen unit; packet.py reads vtables from both units and resolves a slot body in its own unit
  first. The probe holds two `String as fmt::Write` vtables (one per unit, drop slots `drop_in_place<String>` and the code-identical
  StringError drop). Both match the same #115 vtables; each #115 vtable is credited once, to the first probe vtable (log: "credited once").
* Every pointer word is a zero-filled `R_X86_64_RELATIVE` slot, as in the probe. Its addend comes from the #115 `.rela.dyn`
  (the value is read from the target, not linked). Each addend is accepted on one of these grounds, recorded per slot in [records.json](records.json):
  - body (292 slots): it is the start of a registered byte window of the probe function length, equal to the probe body outside relocation fields.
    All drop slots are accepted this way, including the 21-byte String drops whose #115 labels name an identical-code-folded
    `drop_in_place<serde_json::de::Deserializer<StrRead>>`.
  - window (84 slots): the slot points at a registered window whose label names the probe v0 symbol. For the StringError `fmt` methods
    (external in the probe) the label is a truncated prefix of at least 80 characters of that symbol, covering the
    `NvXsf_...convert` impl path. Two `String` methods are labelled with their demangled names (aliases in packet.py).
  - matched (10 slots): the slot points at a Display vtable matched here.
  Windows with "unmatched" in the label are never accepted.

3 further matches are already registered and get no credit: 0x64032c8 (`node115-serialization-fork-cgu-data-64032c8`),
0x6408be8 and 0x649f870 (`node115-storage-relro-*`).
Rejected candidates and their reasons are listed in [offline.log](offline.log). Two are `io::Error` Debug vtables at 0x64015d0 and
0x64c3270 whose drop windows differ from the probe. The rest are Error vtables of other Self types, slices starting inside another
vtable (the 16-byte-shifted Display candidates), or a String vtable at 0x6405d98 with relocations at every word; their relocation offsets differ.

## Owner

The dependency is the library that defines the impl. As in RE-002-node115-core-dyn-debug-vtables, the component is that of the
registered function whose RIP-relative LEA loads the vtable, with `foundation` when users span components or none are registered.
That is a default, not evidence. Counts: foundation 100, transport 5, node-runtime 2, constants 1, action-wire 1, storage 1.

## Not covered

`PoisonError<T>` Debug, `Adapter<T>` fmt::Write and the other generic vtables need the concrete `T` and are left open.

## Reproduce

```sh
sh research/work-items/RE-002-node115-lib-multi-method-vtables/build.sh
python3 research/work-items/RE-002-node115-lib-multi-method-vtables/packet.py
python3 tools/run_tests.py --only tests/test_node115_lib_multi_method_vtables.py
```

# RE-002 · multi-slot alloc/std trait-object vtables in node #115

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue #11390.

## Claim

55 new `.data.rel.ro` data windows, 2,416 bytes, are trait-object vtables of four library impls:

| Vtable | Size | New | Dependency |
| --- | ---: | ---: | --- |
| `<std::io::Error as core::fmt::Debug>` | 32 B | 29 | rust-std |
| `<alloc::string::String as core::fmt::Write>` | 48 B | 6 | rust-alloc |
| `<StringError as core::fmt::Display>` | 32 B | 10 | rust-alloc |
| `<StringError as core::error::Error>` | 88 B | 10 | rust-alloc |

`StringError` is the private type that `impl From<String> for Box<dyn Error + Send + Sync>` boxes.
The Error vtable slot at offset 40 is the Display supertrait vtable (trait upcasting); each one points at a Display vtable of this packet.

For each window:

* Relocation offsets and every non-pointer word (size, align) equal the vtable rustc 1.95.0 emits in [probe.o](probe.o).
  [probe.rs](probe.rs) and [build.sh](build.sh) give the build: staticlib, thin LTO, 2 codegen units, opt-level 3, and a
  `#[global_allocator]` stand-in that calls `_rjem_sdallocx` with the tikv-jemallocator flags. The rebuild is byte-identical.
  [probe-cgu1.o](probe-cgu1.o) is the second codegen unit, which holds `core::error::Error::cause`.
* Every pointer word is a zero-filled `R_X86_64_RELATIVE` slot, as in the probe. Its addend comes from the #115 `.rela.dyn`
  (the value is read from the target, not linked). Each addend is accepted on one of these grounds, recorded per slot in [records.json](records.json):
  - body (122 slots): it is the start of a registered byte window of the probe function length, equal to the probe body outside relocation fields.
    All drop slots are accepted this way, including the 21-byte String drops whose #115 labels name an identical-code-folded
    `drop_in_place<serde_json::de::Deserializer<StrRead>>`.
  - window (62 slots): the slot points at a registered window whose label names the probe v0 symbol. For the StringError `fmt` methods
    (external in the probe) the label is a truncated prefix of at least 80 characters of that symbol, covering the
    `NvXsf_...convert` impl path. Two `String` methods are labelled with their demangled names (aliases in packet.py).
  - matched (10 slots): the slot points at a Display vtable matched here.
  Windows with "unmatched" in the label are never accepted.

1 further match, 0x64032c8, is already registered (`node115-serialization-fork-cgu-data-64032c8`) and gets no credit.
Rejected candidates and their reasons are listed in [offline.log](offline.log). Two are `io::Error` Debug vtables at 0x64015d0 and
0x64c3270 whose drop windows differ from the probe. The rest are Error vtables of other Self types, or slices starting inside another
vtable, and their relocation offsets differ.

## Owner

The dependency is the library that defines the impl. As in RE-002-node115-core-dyn-debug-vtables, the component is that of the
registered function whose RIP-relative LEA loads the vtable, with `foundation` when users span components or none are registered.
That is a default, not evidence. Counts: foundation 49, transport 5, constants 1.

## Not covered

`PoisonError<T>` Debug, `Adapter<T>` fmt::Write and the other generic vtables need the concrete `T` and are left open.

## Reproduce

```sh
sh research/work-items/RE-002-node115-lib-multi-method-vtables/build.sh
python3 research/work-items/RE-002-node115-lib-multi-method-vtables/packet.py
python3 tools/run_tests.py --only tests/test_node115_lib_multi_method_vtables.py
```

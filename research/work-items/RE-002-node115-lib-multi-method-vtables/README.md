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


Rerun note (2026-12-23): rows in the `*vaults-relro*` data shards are ignored when the packet decides what is
already registered (`WITHDRAWN` in packet.py), because their owner is withdrawing every vaults-relro row that
doubles a library window; without that, the check counted 27 of these windows as theirs.

## Owner

The dependency is the library that defines the impl. As in RE-002-node115-core-dyn-debug-vtables, the component is that of the
registered function whose RIP-relative LEA loads the vtable, with `foundation` when users span components or none are registered.
That is a default, not evidence. Counts: foundation 100, transport 5, node-runtime 2, constants 1, action-wire 1, storage 1.

### Three String writer references

At revision `cabba0dd2d5f477f946f2d2d99e24a834ec413bf` the vtable
packet still had three unassigned users even though the compiled consumer
windows had reached the registry. Its reproduction test failed at the
first missing window for `0x159b4af`. Replaying `packet.py --write` binds
the three sites below to foundation dependency windows. All coordinates
are #115 ELF VAs. Each instruction is a seven-byte `lea rax,[rip+disp32]`.

| Consumer window | LEA VA | Instruction bytes | Vtable VA |
| --- | --- | --- | --- |
| node115-harness-units-159b470 | 0x159b4af | 48 8d 05 c2 44 e6 04 | 0x63ff978 |
| node115-hyper-client-objects-159d600 | 0x159dd23 | 48 8d 05 4e 1c e6 04 | 0x63ff978 |
| node115-hyper-client-objects-2a64e20 | 0x2a65543 | 48 8d 05 5e 1a 9e 03 | 0x6446fa8 |

The [Serde collect_str census](../RE-001-node115-harness-units/census.json)
records a PC32 field at offset 0x42. Both
[Hyper connector closures](../RE-002-node115-hyper-client-objects/census.json)
have this field at 0x726 with addend -4. Their displacements select
different 48-byte `String as fmt::Write` tables. All three prior operand
comparisons cover 16 non-pointer bytes. This packet checks the four
eight-byte slots at +0, +24, +32 and +40 against the vtable probes.
The additional ownership evidence changes no table extent, slot or
rejection. One of nine users of 0x63ff978 and 18 of 19 users of 0x6446fa8
still lack a registered code window at this revision. No gate changes.

The focused regression test below also flips one displacement bit at
each site. To inspect instruction boundaries offline with GNU objdump 2.42
start at the registered window entries.

```sh
node=artifacts/node/115/hl-node
objdump -d -M intel --start-address=0x159b470 --stop-address=0x159b4b6 "$node"
objdump -d -M intel --start-address=0x159d600 --stop-address=0x159dd2a "$node"
objdump -d -M intel --start-address=0x2a64e20 --stop-address=0x2a6554a "$node"
```

## Not covered

`PoisonError<T>` Debug, `Adapter<T>` fmt::Write and the other generic vtables need the concrete `T` and are left open.

## Reproduce

```sh
sh research/work-items/RE-002-node115-lib-multi-method-vtables/build.sh
python3 research/work-items/RE-002-node115-lib-multi-method-vtables/packet.py
python3 tools/run_tests.py --only tests/test_node115_lib_multi_method_vtables.py
```

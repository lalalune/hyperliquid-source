# RE-002 · core::fmt::Debug trait-object vtables in node #115 (rust-core data)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue #11390.

## Claim

75 new `.data.rel.ro` data windows, 2,400 bytes, are `&dyn Debug` vtables for core leaf types:
`u64` 48, `core::fmt::Error` 8, `u32` 6, `u8` 5, `i64` 4 and `()` 4.
Each is 32 bytes: a null drop word, size, align and one `fmt` word.

* The 24 header bytes equal the vtable rustc 1.95.0 emits for the same type in [probe.o](probe.o) ([probe.rs](probe.rs), [build.sh](build.sh); the rebuild is byte-identical).
* The `fmt` word is a zero-filled `R_X86_64_RELATIVE` slot in #115, as in the probe. Its addend comes from the #115 `.rela.dyn`
  (the value is read from the target, not linked). It points at the start of a registered byte window whose label names the
  same v0 core symbol as the probe relocation, and no window with "unmatched" in its label.
* For `()` the 10 #115 method windows also equal the probe method body outside relocation fields.
  The integer methods in #115 are 164 to 421-byte LTO instances, unlike the 35-byte probe body, so for them the method
  identity rests on the registered windows, not on this probe. `core::fmt::Error` windows are 25 bytes against 21 in the probe.

3 further matching vtables were already registered (`node115-storage-relro-*`) and get no credit here.
2 slots that point at the `()` method but carry size 8 and align 8 are rejected: their Self type is not `()`.
All numbers are in [offline.log](offline.log) and [records.json](records.json).

## Owner

Dependency `rust-core` (the vtables are for core impls). The component is the one of the registered functions whose
RIP-relative LEA loads the vtable: foundation 60, orderbook 5, abci 3; foundation also for 5 vtables loaded from several
components and for 2 `()` vtables (0x63fd280, 0x6447348) whose only users lie in unregistered functions (default, not evidence).

## Not covered

Vtables of the same shape whose method is a generic instance (`<&T as Debug>::fmt` and similar, legacy hashed symbols) or
an unregistered function. Those need the concrete `T` and are left open.

## Reproduce

```sh
sh research/work-items/RE-002-node115-core-dyn-debug-vtables/build.sh
python3 research/work-items/RE-002-node115-core-dyn-debug-vtables/packet.py
python3 tools/run_tests.py --only tests/test_node115_core_dyn_debug_vtables.py
```

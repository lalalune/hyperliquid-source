# RE-011 · #3917 · Two lazy cells and the withdrawal error vtable

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. Static inputs only.

The [data audit](../RE-011-i3917-bridge-referenced-data/) left four
pointers supported only by the shape of the compiled object. Can the
objects instead refer to the rebuilt functions themselves?

| Slot | Source of the pointer | Destination | Bytes | Four-byte fields |
| --- | --- | --- | ---: | ---: |
| 0x64f0108 | address cache | 0x154d390 registry | 5,594 | 90 |
| 0x64f01c0 | build-mode string | 0x1568de0 argument summary | 2,364 | 54 |
| 0x648c5f8 | error vtable +0 | 0x44e0810 drop | 842 | 16 |
| 0x648c610 | error vtable +24 | 0x46ef6d0 Debug | 58 | 3 |

[Two clean builds](offline.log) agree. Each compiled absolute relocation
names the function compared at the destination. The verifier checks the
complete on-disk data bytes, alignment, pointer positions, addends and
#115 dynamic relocations. For text, all differences fall inside the
compiled relocation fields. [Records](records.json) preserve every raw
difference offset, both hashes and the compiler's fields.

## Lazy cells

[Stage](stage.py) combines the [lookup](../RE-011-node115-agy-bridge-batch1/cache_lookup/),
[registry](../RE-001-i3917-bridge-arbitrum-contract-registry/probe/) and
[argument builder](../RE-006-node115-transport-4of4-dec24-build-mode-initializer/).
The registry returns the populated map inside a parking_lot mutex.
It forces a LazyLock of String on both overlay branches. The original
argument builder remains in its five-unit base crate. Its function is
made public so the registry can declare its own cell with that initializer.
The lookup (0x154ad50, 589 bytes) and both initializers come from one build.
All 11 lookup references resolve to the same 40-byte object after accounting
for field offsets. Five registry references resolve to the 32-byte string cell.
A local build with the argument builder in the registry crate produced 2,399
bytes instead of 2,364. The split is a compiler experiment.

## One error type

[Payloads](payloads.rs) and the staging script combine the [418 message arms](../RE-010-i3912-error-display-match/)
with the [owned payloads](../RE-005-node115-error-drop-glue/). An actual
coercion to `&dyn Debug` emits the vtable. The same type supplies both
drop and Debug, with a compile-time size of 112 and alignment of 16.
Debug formats via Display. All 225 offsets in the four drop tables agree
with the compiled branches. A separate rlib build of the same source
also matches the 14,879-byte Display body at 0x46ef710 outside 596 fields
and all 418 branches, including tag 158 used in the
[duplicate withdrawal path](../RE-005-node115-bridge-request-mutation/request-error-format/).
The fully optimized cdylib produced a shorter Display body. No single
linked image is claimed.

## Limits and reproduction

The cache layout and enum are inferred. The nested Ethereum payload
retains the drop model's filler and its formatter covers only the
literal subset. Generic helper bodies, the full configuration, panic
coordinates and untested relocation destinations are outside this check.
The control cases change individual operands, slots, state, size, jump
entries and code. No changes to registered bytes, ownership or gates.

Run from the repository root with rustc 1.95.0, the two locks' crates cached,
Python and the local #115 artifact. The build uses Cargo's jemalloc links
override with the prefixed allocator and the existing object-capture linker.
Use an empty output directory for each run.

```sh
p=research/work-items/RE-011-i3917-bridge-typed-slots
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/typed-bridge
python3 -B "$p/verify.py" work/typed-bridge --self-test
```

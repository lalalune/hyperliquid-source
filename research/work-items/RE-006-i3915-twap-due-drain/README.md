# RE-006 #3915 · Draining TWAP deadlines

Orderbook. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 1cc684b138. MIT. Can a single compiled Rust scheduler
explain the heap, stale-key and batch handoff paths of all four drains?

## FDEs and calls

ELF VAs, ends exclusive. The verifier checks the indicated incoming
calls, the collector at +0x44d and both slice calls at collector +0x6d
and +0x24e. It also checks the ten call fields against compiler RELAs.

| Caller FDE and sites | Drain | Collector | Slice |
|---|---|---|---|
| 0x5ace710 at 0x5ace845 and 0x5acea89 | 0x5a15290..0x5a1571d | 0x5b315b0 | 0x5a33760 |
| 0x54b66b0 at 0x54bb9c3 | 0x5a15720..0x5a15bad | 0x5b2fd20 | 0x5a31640 |
| 0x54a9c70 at 0x54af153 | 0x5a15bb0..0x5a1603d | 0x5b2ee50 | 0x5a32be0 |
| 0x5acf840 at 0x5acf975 and 0x5acfbb9 | 0x5a16040..0x5a164cd | 0x5b2f650 | 0x5a305e0 |

## Observations and reconstruction

At +0xa0 the heap root supplies an ID at +0, signed date at +8,
unsigned seconds and nanos at +12 and +16 and user at +20. The live
index at tracker +24 is searched by user then ID. The ring paths call
0x57f4ac0 and 0x57f36b0. The inner search tests its result without a
value load. Missing user and missing ID paths pop via 0x4ecae60 at
+0x90 and +0x34b respectively. The time comparisons begin at +0x251.
A live entry due at or before the input stamp pops at +0x364. The
append copies 20 user bytes and stores the ID at +24, stride 32.
The call at +0x44d receives the owning iterator and six pointers
assembled at rsp+0xa0. Unwinding before transfer releases capacity
times 32 at +0x47f when allocated.

[Due-batch](../RE-006-node115-twap-advance-source/due-batch/README.md)
established the logical behavior. [Drain-native](../RE-006-i3915-orderbook-rebuild-drain-native/README.md)
compiled 1106 bytes against 1165. [drain.rs](drain.rs) adapts its
heap and the [market sweep](../RE-006-i3915-twap-sweep/README.md)
allocator and priority-range map. Here the inner lookup tests
membership, and filter_map owns its context. Three borrowed context
arguments in place of raw pointer captures and a positive inclusive
comparison give the full match. In scratch, raw pointer captures in
the filter_map produced 1155 bytes. Binding the whole entry as well
as the fields changed spill slots. These are compiler observations.
The inferred contract discards stale keys regardless of timestamp,
stops at the first live future entry, and dispatches duplicates after
the entire batch is removed. No secondary lookup occurs in these roots.

## Comparison

Two fresh builds yield identical symbols, fields and unwind bytes.
All four FDEs agree at 1130/1165 bytes raw, 1165/1165 after placement.
There are ten signed PC-relative fields per copy, each with addend -4.
The verifier uses target call destinations, checks memcmp GLOB_DAT,
growth and sized-free RELATIVE slots and the _Unwind_Resume PLT jump.
No masks. It places the CIE personality slot, FDE CIE distance, start
and LSDA displacement. The 32-byte CIE, 84-byte FDE and LSDA then agree.
Two more FDEs match the 1125 non-field bytes at 0x2d31530 and
0x2d319c0, with different collectors. Both are outside this lane and
excluded. No gate change.

[unplaced.bin](unplaced.bin) is the compiler body. [bodies.bin](bodies.bin)
contains the four placed copies in table order. [windows.json](windows.json)
preserves raw differences, relocation records, incoming calls, unwind
bytes and helper comparisons. Heap pop and both ring searches match
after checking their own RELAs and placing memcmp at 0x64dfb50. No helper credit. The local collector is
1196 bytes versus 1077. The slice callback is an unresolved external Rust
boundary. Its two-tag output, 112-byte payload layout and context types
are projections based on the [collector analysis](../RE-006-i3915-orderbook-rebuild-slice-collector/README.md).
Tests substitute a recorder. Full collector, callback, dynamic runtime
and unwind behavior remain open. No vtable reference in the roots.
Next isolate the collector's callback reference lifetime and allocation.

Five host tests cover layout, missing user and ID, future stale keys,
signed date and unsigned time boundaries, equal deadlines, duplicates,
filtered results and vector growth. Each root has 1165 single-byte
mutation checks, ten wrong destinations and four malformed compiler
input checks. No captured executable was run.

## Reproduce

Standard-library rlib, rustc 1.95.0, edition 2024, opt-level 3, overflow
checks, PIC, 256 codegen units, save-temps and LLVM inline threshold 250.
See [offline.log](offline.log) for versions and results.

```sh
d=research/work-items/RE-006-i3915-twap-due-drain
mkdir -p work
python3 "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Regenerate with `python3 "$d/verify.py" --write --register` and `make catalogue`.

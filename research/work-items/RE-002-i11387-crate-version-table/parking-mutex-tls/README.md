# RE-002 #11387 · RawMutex TLS code generation

Foundation dependency on Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 95114b071230243e8de843118353b7b148155d55. Only this packet changes.

## Evidence

[Offline comparisons](offline.log) establish that changing only the final
Rust crate type reproduces the previously unexplained extent split in
[tokio-notify-features](../tokio-notify-features/README.md). Both consumer
links use the same parking_lot 0.12.3 default and parking_lot_core 0.9.12
without features. The binary produces 1709 bytes with GOTTPOFF twice.
The cdylib produces 1693 with TLSGD and __tls_get_addr. No aligned credit
for the binary. The latter object matches 1598 bytes raw and 1693 after
placement at ELF VA [0x5bb59d0,0x5bb606d). Its 52 exception bytes at
0x3fb494 agree raw. Both incoming Tokio calls resolve through 0x64e01f8.

The [timed-acquire comparison](../../RE-012-node115-timed-acquire/README.md)
provided the helper map and TLS offset. A second use in Condvar at
0x5bb46a2 has the same displacement. GNU ld relaxes the compiler's
16-byte pair using its actual 48-byte THREAD_DATA section at offset
0xca8 within a modeled 0x1180 TLS block. Only the relaxation is consumed
from this partial link. Unrelated undefined hidden symbols resolve to zero
there. The other 28 compiler fields use S-4-P with the earlier placements,
checking relative slots, import names, direct FDE starts and four panic
line/column pairs. Path lengths remain 104 versus 73. No masks. Moving
TLS eight bytes, flipping each body byte separately or perturbing the
exception record fails. Original linker, TLS allocation, helper identity
and package uniqueness remain open. This experiment establishes a sufficient
codegen context, not the historical crate type.

## Reproduce

From the base with cached dependencies and make fde-index, run

```sh
p=research/work-items/RE-002-i11387-crate-version-table/parking-mutex-tls
for n in c d; do
  bash "$p/build.sh" work/m387$n || exit 1
  python3 -B "$p/replay.py" work/m387$n >work/m387$n.out || exit 1
  cmp "$p/offline.log" work/m387$n.out || exit 1
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both builds agreed. Rust 1.95.0 ThinLTO with overflow checks, binutils
2.42 and other versions in log. Direct --locked failed on the base.
Temporary offline metadata adds only node115-action-enum-variant-matchers
to node115-msgpack-number-identifier dependency edge, checked by diff
and resulting digest. Original lock d4b3032c449a8d65f9a75fa4e4c186bbb47d045d0479c68c69d4809dbf50181f.
MIT or Apache-2.0 sources remain in src/net-utils/vendor with licenses.
No capture or consumer execution. Additional attribution only for
node115-timed-acquire-5bb59d0. No new coverage or gate. Next compare
Condvar with the same layout and verify its mutex edges.

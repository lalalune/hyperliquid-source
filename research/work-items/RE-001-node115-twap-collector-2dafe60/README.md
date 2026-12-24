# RE-001 #3906 · Recovery of TWAP map collector 0x2dafe60

Foundation. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d15f473c0a on b79bcc3d07. Static only. This resolves the
[rejected parent](../RE-001-node115-last-row-2db01c0/) while retaining
that negative result. No gate change.

## Evidence

ELF VA range [0x2dafe60, 0x2daff6f), one complete FDE. In the
[TWAP state producer](../RE-004-node115-twap-state-number-text/)
[0x2b7d0a0, 0x2b7ee4f), both 0x2b7d549 and 0x2b7e19f call this
collector. check.py replays the caller hash and both instructions.
The row has an unsigned key at +0 and 120 bytes of state at +8.
The model uses the writer's offsets. Concrete field types are inferred.

- Inputs of length 0 or 1 skip sorting. From 2 through 20 the call
  at 0x2daff2d uses 0x26c8c40. The unsigned branches at 0x26c8cd9
  and 0x26c8dab shift rows only on strict inequality. From 21,
  0x2daff3c uses slot 0x64e8648, relocated to 0x4f43910.
- At 0x2dafe8c the call to 0x2318d90 exchanges adjacent equal-key
  rows before dropping the old state. The last row in sorted order
  survives each run. The count is reloaded at 0x2dafe98. At most 64
  retained rows take the deque branch to 0x24d8f30. Above 64,
  the end pointer uses count times 128 before calling 0x23b1160.
- The target's 26-byte LSDA leaves the deduplication call uncovered.
  A shrink failure lands at +250 and drops the deque via 0x2dda090.
  A long-sort failure lands at +231 and drops the vector via 0x2e04090.
  Both paths resume through 0x63f0a50.

## Implementation and comparison

The earlier model gave 221/271 raw and 219/235 outside relocations.
Its first unmasked mismatch was +234 and its landing pads were reversed.
Here rows.rs shares the same replacement predicate with a second
deduplication caller. main.rs retains the collection drop functions.
The collector and deduplicator now share one compilation unit. With
eight ThinLTO units and LLVM inline threshold 250, the earlier extra
unwind edge disappears. Threshold 220 still emits a 277-byte function
ending with an extra indirect panic_in_cleanup call. The comparison
rejects that entire extent. These are probe parameters. The original
compiler flags remain unknown.

Two clean builds produce identical records and [body.bin](body.bin).
One placement, 237/271 raw and 235/235 outside nine four-byte ELF
relocations (eight PLT32 and one GOTPCREL, all addends -4). Resolve
local section symbols at offset zero and check every linked destination.
The normalized CIE, CFA instructions and LSDA agree apart from four
extra trailing DW_CFA_nop bytes in the object. Reject both one-byte
shifts, truncation, extension and one low-bit mutation at each position.
[comparison.json](comparison.json) retains source and target hashes,
linked bytes, operands, unwind evidence and the full control.

Five of seven same-build Rust helpers qualify outside their own fields
and have matching frames. The deduplicator has the earlier placement's
object and target hashes. No further helper credit. The tree collector
is 369/370 bytes and shrink is 357/334 (compiled/target). Next isolate
the tree collector's first differing edge. Transitive calls, the full
data and unwind layout and whole-component identity are open. No
vtable edge observed in the collector.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12 and Capstone 5.
The MIT source adapts the earlier collector and allocator interface.
build.sh uses only the rustc 1.95.0 sysroot, edition 2024, opt-level 3,
overflow checks and upstream bitcode. The linker is disabled. No captured
or probe executable runs. Start with fresh output directories.

```sh
q=research/work-items/RE-001-node115-twap-collector-2dafe60
for i in a b; do bash "$q/build.sh" work/tw85$i; done
python3 -B "$q/check.py" work/tw85a work/tw85b | diff -u "$q/offline.log" -
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Append --write to regenerate the two evidence files. Append --register
for registration and run make catalogue with the packet staged.

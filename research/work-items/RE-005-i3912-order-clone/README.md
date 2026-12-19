# RE-005 #3912 · Order payload clone at 0x51f7d30

Component action-wire, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the 519-byte clone and its exception path be reproduced using the
types of the [555-byte sibling](../RE-001-i3912-payload-clones/)?
One new first-party FDE qualifies outside relocations. No gate change.

## Reproduce

Run from the repository root at 2911f2cf6a plus this packet and its
registration. Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2),
Cargo 1.95.0, GNU binutils 2.42, Python 3.12.3 and pyelftools 0.33.

```sh
p=research/work-items/RE-005-i3912-order-clone
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/order82a
bash "$p/build.sh" work/order82b
python3 -B "$p/census.py" work/order82a work/order82b >work/replay82.log
diff -u "$p/offline.log" work/replay82.log
python3 -B -m unittest tests.test_i3912_payload_clones
objdump -d --start-address=0x51f7d30 --stop-address=0x51f7f37 artifacts/node/115/hl-node
```

Each build uses a fresh work directory. build.sh copies the MIT probe
from a81598aa1e with its Cargo.lock, release ThinLTO, overflow checks
and tikv-jemallocator 0.6.0. It saves the per-unit objects for three
variants. Neither probe nor captured node is executed. To regenerate,
append `--record` to the Python comparison, then run separately with
`--register` for fp-action-wire and run `make catalogue`.

## Evidence

All addresses are original ELF VAs. The caller FDE is
[0x51f5970, 0x51f6cbe). It subtracts 0x86 from the tag. Signed slot 14
of the table at 0x91dd90 selects 0x51f5e48. This arm advances the input
by eight, calls 0x51f7d30 at 0x51f5e4f and stores 0x94 at 0x51f5e89.
The [serializer tag map](../RE-010-action-serialize-tag-dispatch-115/variants.tsv)
identifies index 14 as Order.

In [0x51f7d30, 0x51f7f37), input +16 supplies the count tested against
0x249249249249249 before allocating 56 bytes per element. The loop at
0x51f7d90 copies the individual fields. An empty vector uses pointer 8.
The test at +24 of the input skips the second vector for the high-bit-only
sentinel. Otherwise its count at +40 is scaled by 32 with separate high
bit and allocation limit checks. The copy at 0x51f7e89 uses memcpy.
During exceptional exit, 0x51f7f1c tests the first count in rbp and
skips deallocation for zero. The nonzero path supplies the buffer and
56 times the count to the call at 0x51f7f29. Both paths resume unwinding.

## Implementation and comparison

The unmodified derive emits 555 bytes. It matches 0x5b4aa60, already
registered, and uses a stack flag in cleanup. Converting the cloned orders
through a boxed slice gives exact capacity and recovers the register test.
Keeping the derived builder clone still emits 526 bytes, with two extra
pointer adjustments. [clone.rs](clone.rs) instead copies the fee, clones
the sub-builder vector and copies the builder address in that order.
This yields 519 bytes with unchanged field types. These choices reproduce
observable code generation. They do not identify the original source
spelling or prove the inferred field names.

Both builds agree on the complete STT_FUNC in bodies.bin and on the
controls. [census.json](census.json) preserves the hashes, raw differences
and object fields. 487/519 bytes match raw, 487/487 outside seven GOTPCREL
and one PLT32 displacement, each four bytes with addend −4. All eight
sites match the sibling's symbol sequence. The ELF relative slots resolve
to 0x141e264, 0x6355830 and 0x635de30, attributed from the sibling to
allocation error, malloc and sdallocx. Dynamic imports confirm memcpy
and the unwind PLT entry. No vtable or literal operand occurs.
[offline.log](offline.log) records 16 matching relative CFI rows and
a raw-equal 24-byte LSDA at 0x396b8c with three call-site entries.
Truncation, extension and all 519 single-byte XOR-1 changes fail,
including those confined to displacements.

## Limits

Only 0x51f7d30 receives credit. The caller, allocator internals, runtime
import implementations, final layout and whole ELF remain open. Another
lane can check 0x3d195f0 independently against this same object and verify
its caller, slots and exception table before counting that copy.

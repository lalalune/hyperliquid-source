# RE-001 #3906 | What does cancelling node_ip_updater release?

Foundation, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `597426ecb13c4afd4d70c6cb1d2fdc6445b63e5e`.
Static analysis only. This adds one previously unregistered complete FDE,
classified as rust-core dependency glue for the named foundation launcher.
The [source location edge](../RE-001-node115-loc-edge-5a7e4b2/) connects
the launcher to base/lu.rs line 215.

## Observations

All addresses are ELF VAs with exclusive ends. In 0x5a7e360..0x5a7e539 the
launcher copies 320 bytes from rsp+0x30 into a new allocation. Relative to
that buffer, the three words at +0x40 are from the empty or cloned tree
path (call at 0x5a7e3b8 to 0x521b4d0). The two pointers at +0x108 and
+0x110 come from input +0xb0 and +0xc0 after atomic increments. The input
at +0x160 supplies 20 bytes at +0x118. Byte +0x139 starts at zero.
At 0x5a7e456 the name points to 0x93b78b. The vtable at 0x64b8fa0
is referenced at 0x5a7e45d before handoff to 0x15d6730 and again at
0x5a7e4da during cleanup. Its RELATIVE slots bind drop 0x5a3be70 and
poll 0x5a7e540, with size/alignment 320/8. A direct call at 0x5a7e526
reaches the same drop.

The drop FDE at 0x13a28cc covers **0x5a3be70..0x5a3c2a3**. The normal
paths depend on +0x139.

- State 0 releases both pointer captures then the tree at +0x40.
- State 3 first tests +0x100 and +0xf8. If both are 3, it decrements
  through +0x90, selects a last-reference call by +0x88, then passes
  +0x98 to 0x5a52490. It releases the tree at +0x58 and, only if +0x138
  is set, the 24-byte-stride collection at +0x20. It clears +0x138,
  releases the 32-byte-stride collection at +0, then releases the captures.
  Both collection paths distinguish a tree by the high-bit-only capacity
  sentinel and skip deallocation for zero capacity.
- Other states return. The two capture decrements use last-reference
  slots 0x64e72c0 and 0x64e6f20. Unwind paths can call the map drops
  below out of line before resuming through the PLT.

In poll 0x5a7e540..0x5a7f395 the call at 0x5a7e632 passes +0x70 to
0x5a2f550. The poll sets +0x138 at 0x5a7e876, clears it at 0x5a7ef09
and writes state 3 at 0x5a7f214. [offline.log](offline.log) contains
selected instruction bytes and addresses, both build hashes, FDE/LSDA
bytes, relocation destinations, helper mismatches and corruption results.

## Reproduction

Run from the repository root on Linux x86-64 with rustc and Cargo 1.95.0,
Capstone 5.0.7, pyelftools 0.33 and the vendored build prerequisites.

```sh
d=research/work-items/RE-001-node115-foundation-ip-drop
python3 "$d/replay.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5a3be70 --stop-address=0x5a3c2a3 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a7e360 --stop-address=0x5a7f395 artifacts/node/115/hl-node
```

To register from the base, use `python3 "$d/replay.py" --register` then
`make catalogue`. Replay builds only tikv-jemallocator 0.6.0 from the
[existing locked graph](../RE-001-node115-foundation-spawn-wrapper-w2/crate/)
offline. It emits two identical sets of seven objects from [ip_drop.rs](ip_drop.rs)
using that dependency and the repository L1Map. It never links or runs the probe.
The vendored allocator warns about cfg values mipsel and powerpc64le.

## Comparison and limits

[bodies.bin](bodies.bin) holds the unchanged 1,075-byte compiler section.
On the one new window, 988 bytes match raw, **967/967** outside the 27
four-byte PLT32 or GOTPCREL operands in [windows.json](windows.json).
Each has addend -4. Replay checks every destination and GOT RELATIVE
addend, rejects every single-byte low-bit flip, truncation and trailing
INT3. One relocation-qualified body, zero raw-equal, zero unmatched.
The LSDA bytes agree. The object FDE has four extra trailing DW_CFA_nop
bytes (length 0x44 vs 0x40). The remaining CFI agrees. CIE, personality
and FDE placement identity remain open.

Six already registered helpers were checked against this build, with
no additional coverage. The three map drops match including their
outgoing bindings. The three dying_next bodies differ starting at +0x17.
Their counts below exclude only compiler relocation fields for diagnostics.
The comparator rejects them as matches.

| Start | Helper | Raw equal | Differences outside fields |
|---|---|---:|---:|
| 0x5242510 | captured and local tree drop | 135/139 | 0 |
| 0x5a3dbd0 | wide map drop | 148/155 | 0 |
| 0x5a3ed30 | narrow map drop | 164/171 | 0 |
| 0x51dc470 | tree iterator | 145/938 | 766 |
| 0x51ded00 | narrow iterator | 141/938 | 769 |
| 0x51df460 | wide iterator | 144/938 | 768 |

The timer, opaque finalizers, saved bytes, concrete key/value types and
conditional move are layout hypotheses. The probe models cancellation,
including a move that can leave the narrow map uninitialized across an
await. It does not recover the poll computation. A single codegen unit
gave 1,292 bytes. With 16 units, retaining only reverse traversal gave
632 bytes. Retaining forward traversal recovered the inlined tree drops.
The launcher itself remains unmatched (earlier 482-byte candidate vs
473), as do the complete task vtable, allocator and finalizer semantics
and whole-ELF identity. No gate change. Next test whether the observed
late 20-byte copy and unwind slots can be recovered in the launcher.

# RE-001 #3906 | Subscriber insertion at 0x4dd6a10

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c5ea6f6edc. MIT harness. Static comparison only. One new
foundation window. No gate change.

## Observation

The [.text FDE](../RE-001-node115-loc-edge-4dd6f27/) at ELF virtual
addresses [0x4dd6a10, 0x4dd7004) has two index failure paths. Both
load the text at 0x9171a2 and Location at 0x649cc08. The latter points
to `base/src/l1_map/entry.rs:64:17` at 0x4402cd. Tree demotion checks
length against 32 at 0x4dd6a41. On a ring miss the promotion check
uses 64 at 0x4dd6b94. The demotion and promotion calls at 0x4dd6add
and 0x4dd6bdc reach 0x5b6ebc0 and 0x5156af0, respectively. At
0x4dd6df0 the comparison width is 20. At 0x4dd6e62 the previous
16-byte value is copied out before replacement. A miss returns a
zero first word at 0x4dd6f04.

The incoming call at 0x4fca396 in the 0x4fca1c0 FDE passes a map at
RBX+0x6b0, a pointer to a copied 20-byte key, a dword and a pointer.
The next function [0x57e7720, 0x57e77ee) stores the dword at RSP+24
and the pointer at RSP+16 before calling the insert at 0x57e773f.
When the returned pointer is nonzero it decrements the count at
+0x1f0. Last sender cleanup calls 0x581b8c0 on +0x80. The wake path
can dispatch indirectly at 0x57e77ae. The Arc slow path uses slot
0x64e5b80, also seen in [subscriber cleanup](../RE-001-node115-foundation-subscriber-drops/).

## Inference and comparison

This narrows the [retention witness](../RE-001-node115-foundation-subscriber-retain/)
to a sender followed by four initialized bytes and padding. The Rust
probe places the tag first in source order, with the pointer first in
memory. The meaning of the tag and the channel payload type remain
unknown. The caller is a separate control because its component is
unresolved.

| Range start | Bytes | Raw equal | Outside fields | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x4dd6a10 | 1,524 | 1,426 | 1,424/1,424 | 25 |
| 0x57e7720 control | 206 | 189 | 182/182 | 6 |

Two linked ThinLTO builds agree byte for byte. [bodies.bin](bodies.bin)
holds the insert followed by the uncredited caller. [windows.json](windows.json)
retains both sets of bindings, ELF hashes of the function bodies and
all four-byte RELA fields (PC32, PLT32, GOTPCREL). Both PLT32 references
to the subscriber destructor use section-relative addends. The check
resolves those before looking up the destination symbol. It checks
the memcmp GLOB_DAT import, both panic constants and relocated path,
GOT targets, direct calls and unwind import. CFI agrees ignoring
trailing zero padding and the LSDA bytes agree. The comparator rejects
length changes and a one-bit change at every position, including fields.
Forcing the vacant add helper inline gives the same length but changes
13 unmasked bytes around the key copy. See [offline.log](offline.log).

## Reproduce

Run at repository root on Linux x86-64 with Rust 1.95.0, Python 3,
Capstone and pyelftools. The script uses the [sender lockfile](../RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.lock)
offline. It specializes temporary copies of the [map](../RE-001-node115-foundation-l1map-insert-calls/src/l1_map/)
with the [borrowed vacant path](../RE-001-foundation-insert-2dc2a60/borrow.py)
and forces the occupied insertion inline. The probe is never executed.

```sh
p=research/work-items/RE-001-node115-foundation-subscriber-insert
bash "$p/build.sh"
python3 -B "$p/check.py" >work/re001-subscriber-insert/replay.log
cmp "$p/offline.log" work/re001-subscriber-insert/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
for bounds in 4fca1c0:4fca671 57e7720:57e77ee 4dd6a10:4dd7004
do
    objdump -d -Mintel --start-address=0x"${bounds%:*}" --stop-address=0x"${bounds#*:}" artifacts/node/115/hl-node
done
```

## Remaining gaps

The helper diagnostics compare source and target bodies excluding
source relocation fields. They give no additional credit. Ring insertion
0x57e9a90 is 291 vs 292 bytes, deallocation 0x635de30 is 152 vs 165,
and the caller's Arc finalizer 0x5a8bd00 is 689 vs 109. Transitive
bindings, the wake vtable, exact message type, CIE and unwind placement,
and whole-ELF identity remain open. Next isolate the grow call inside
0x57e9a90 and check whether an upstream deque user accounts for the
one-byte difference.

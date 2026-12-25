# RE-010 #3917 | Withdrawal final-vote tree append at 0x3566190

Bridge, Linux x86-64 node #115, SHA-256 of `artifacts/node/115/hl-node`
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `b425e1b493555a20a5cc36c997b4ca8c3721b383`.
Static object comparison. Can a single typed instantiation explain the
previously unmatched 3,475-byte append and both arms of its cleanup?

## Evidence

The [tracker model](../RE-010-i3917-bridge-linked-decisions/trackers.rs)
at 0x368c5b0 uses a digest as the final vote value. The
[earlier append experiment](../RE-010-i3917-bridge-append-cleanup/)
instead gave the inner map a compound address and amount key. Both fit
the 96-byte row. In the target the block at 0x356645d loads two 16-byte
halves and compares **all 32 bytes**, including the four bytes that would
be padding in that compound key. The two PCMPEQB results are combined
by PAND at 0x3566481. PMOVMSKB and CMP against 0xffff precede the
branch to 0x35665d3. This supports the fixed-width equality interpretation.
The comparison alone cannot name a particular digest format.

ELF VAs, end exclusive, offsets in decimal to displacement fields.
0x38930b0 +240 reaches [0x3566190, 0x3566f23). In the same object build
the following direct branches reach nine additional complete FDEs.
The records keep distinct compiler definitions even for equal layouts.

| Start | Length | Raw equal | Equal outside RELA | Calls or tail branches inside this graph |
|---|---:|---:|---:|---|
| 0x3566190 | 3475 | 3339 | 3335 | +919 → 0x3911120, +1063 → 0x3909ff0, +2211 → 0x3d65ee0, +3397 → 0x36e1920, +3421 and +3442 → 0x34a4480, +3455 → 0x34aaf30 |
| 0x36e1920 | 139 | 136 | 135 | +119 → 0x3909ff0 |
| 0x34aaf30 | 91 | 72 | 71 | +23 → 0x3d65ee0, +52 and +73 → 0x34a4480 |
| 0x3d65ee0 | 192 | 168 | 168 | +62 and +141 → 0x3d54e40 |
| 0x34a4480 | 330 | 310 | 306 | +151 → 0x3911120, +279 → 0x3909ff0, +312 → 0x34aedf0 |
| 0x3d54e40 | 330 | 308 | 306 | +151 → 0x3911120, +279 → 0x3909ff0, +312 → 0x3d5beb0 |
| 0x34aedf0 | 139 | 136 | 135 | +119 → 0x3909ff0 |
| 0x3d5beb0 | 139 | 135 | 135 | +119 → 0x3909ff0 |
| 0x3911120 | 938 | 906 | 906 | none |
| 0x3909ff0 | 834 | 803 | 802 | none |

The two 330-byte vote drops have equal object text. Three 139-byte
second-map drops also share object text. This leaves seven layouts in
ten physical FDEs, 6,313/6,607 raw bytes equal and 6,299/6,299 outside
77 four-byte fields. Only the parent is new to the registry.

A separate outer build uses the same digest model for the 104-byte
record. 0x388d4b0 +45 reaches [0x3dd51f0, 0x3dd56b9), 1,180/1,225
raw and 1,177/1,177 outside 12 fields. This object text also occurs in
the [compound-key comparison](../RE-010-i3917-bridge-withdrawal-collect/).
The collector alone cannot distinguish those keys. It calls 0x4531b70
at +1055, +1066 and +1160. The outer callee bodies are outside this
comparison. The two registrations are rust-alloc dependency windows,
4,700 physical bytes total. Neither earns first-party credit.

## Implementation and comparison

[census.py](census.py) composes the existing MIT [probe](../RE-010-i3917-bridge-withdrawal-collect/probe.rs)
and [entry roots](../RE-010-i3917-bridge-append-cleanup/entries.rs),
substituting Digest for the inner key and the outer record value.
The inner build uses six codegen units and LLVM import instruction
limit 125. The outer collector uses five units and the default limit.
These are experimental settings. The original build flags are unknown.

[bodies.bin](bodies.bin) contains untouched STT_FUNC bytes.
[census.json](census.json) retains full ranges, hashes, object
relocations, resolved target operands, exception tables and frame records.
Only disjoint zero fields of width four with addend -4 are masked.
PLT32 direct branches follow the exact source definition before symbol
shortening. The unwind stub imports _Unwind_Resume. GOTPCREL slots
bind to allocator and panic addresses or to memcpy and memmove imports.
PC32 fields select three assertion strings and four node.rs Locations
at 367:9, 1538:13, 698:9 and 240:77, plus navigate.rs Locations in the
two tree walks. The checker compares CIE and FDE instructions, permitting
trailing CFI zero padding on exception frames, verifies the personality
indirection and compares each emitted LSDA at its target address.

Two fresh builds agree. With six units and the compound key the append
is 3,541 bytes. With the digest and five units the parent and vector
destructor still match outside relocations, but the vector's +62
destination differs in 211 places outside fields despite equal extent.
The control bytes are preserved. Checks also reject truncation, altered
instructions, changed exception bytes, substituted data, wrong cleanup
destinations and omission of any single append relocation.

## Reproduce

From the repository root, Linux x86-64, Python 3.12.3, GNU binutils
2.42 and rustc 1.95.0 (59807616e, LLVM 22.1.2). The exact common
flags are in [offline.log](offline.log). The builds emit objects only
with the sysroot and repository L1Map. No Cargo dependencies or captured
execution are required.

```sh
p=research/work-items/RE-010-i3917-bridge-digest-rows
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/digest-rows.log
cmp "$p/offline.log" work/digest-rows.log
objdump -d -Mintel --start-address=0x356645d --stop-address=0x356649c artifacts/node/115/hl-node
```

To regenerate the packet use `python3 -B "$p/census.py" --write`.
Registration uses `python3 -B "$p/register.py"` followed by `make catalogue`.

## Remaining gaps

The destinations are checked against observations, so the result is
relocation-qualified. External library implementations, other data,
vtables, global placement and the complete bridge denominator remain
open. No gate change. Next test whether the outer collector and its
292-byte slice drop at 0x4531b70 can both match in the same build.

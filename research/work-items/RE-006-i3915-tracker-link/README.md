# RE-006 #3915 • Which TwapTracker collectors reach state and waiting orders?

Orderbook, Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Base 011c01c8e1. MIT [Wave 3 probe](../RE-006-node115-orderbook-fde-wave3/harness/)
and lockfile, checked against [Wave 2](../RE-006-node115-orderbook-fde-wave2/records.json)
and the linked [TwapState](../RE-006-i3915-twap-time/) and
[TwapOrder](../RE-006-i3915-twap-link/) endpoints. The [Book packet](../RE-006-i3915-book-link/book.py)
supplies ELF helpers and linked dependency checks.

## Direct call evidence

| Serializer | Caller + offset | running_heap | user_to_id_to_state | user_to_id_to_waiting |
|---|---|---|---|---|
| 0x5a0d240..0x5a0d53e | 0x535ef10 + 0x134 | 0x52de380 | 0x52e27b0 | 0x52e8b10 |
| 0x5a0c6a0..0x5a0cad2 | 0x535f0d0 + 0x1b8 | 0x527c270 | 0x528e9a0 | 0x52b3f10 |

The borrowed heap collector calls 0x5a0f9e0 three times and 0x5a0fb90
once. The owned collector calls 0x5a0fb90 four times. For the map fields,
the four collectors call 0x51356d0. The borrowed state and waiting paths
descend through distinct 1,631-byte functions to 0x5a0c010 and 0x5a0df20.
The owned paths descend through 835- or 847-byte tuples, 831-byte inner
collectors and 579-byte tuples to 0x5a0bcd0 and 0x5a0e240 respectively.
[offline.log](offline.log) records complete selected paths with lengths,
object hashes, decimal mismatch positions and placed unwind bytes.

These filters were derived by inspecting #115. The verifier finds other
FDEs with those calls and lengths and requires unique assignments. It
selects the literal run after LegMapLtvpReserveIndex and before TwapIdactivated
at 0x93a70b. Eight contiguous copies of the three keys exist. Assuming a
unique run failed. Using the first copy at 0x5ca89b fails for both bodies.
The borrowed form takes addresses with LEA. The owned form reads 16-byte
prefixes of the two longer names using MOVUPS. The code contains the
remaining suffix stores. No subject operand supplies its own value.

## Implementation and limits

Two rustc 1.95.0 builds produce the same four selected sections. The
TwapTrackerExt candidates reproduce the prior object bytes and relocation
shapes. Placing 23 RELAs increases direct equality from 1,748/1,840 to
1,840/1,840 bytes. Each log entry gives hex offset, decimal type, role
and ELF VA. Apply signed 32-bit S+A-P with A=-4 for PC32 and PLT32,
without masking. Both FDEs match all 148 bytes after CIE-distance and
PC placement. Their shared zR CIE matches once (24 bytes, also shared
with Book). No LSDA. The two shard rows retain the original candidates.

The local HybridMap variant has the same extents and RELA shapes. Under
the same assignments it misses four bytes per function. Twice per body
it tests the byte at r14+0xb or r14+0x1b with cmp 0 / je where the target
uses cmp 1 / jne. These conditions agree on 0 and 1 but disagree on 2.
This isolates a code generation difference. It does not establish actual
invalid flag behavior or the original crate boundary. The external map
probe uses opaque values. No nested helper implementation, heap layout,
vtable, global data or whole-ELF identity credit is claimed.

The 49 controls cover every operand, changed or truncated code, duplicate
and malformed RELAs, swapped map targets, the opposite buffer variant for
each collector, wrong key pool, CIE distance, PC, range and CFI. Next
resolve the 423- and 777-byte heap element serializers independently.

## Reproduce

Linux x86-64 at repository root, Python 3.12.3, pyelftools 0.33, Capstone
5.0.7. Two cargo +1.95.0 build -j4 --release --locked --offline runs use
ThinLTO, opt-level 3, overflow checks and save-temps. No captured code or
probe executable runs. Registration adds --register and runs make catalogue.

```sh
d=research/work-items/RE-006-i3915-tracker-link
python3 "$d/tracker.py" >work/tracker.log
diff -u "$d/offline.log" work/tracker.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_orderbook_fde_wave2_115 tests.test_orderbook_fde_wave3_115
make verify catalogue-check
```

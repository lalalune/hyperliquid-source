# RE-009 #3923 · Replay timer predicates in the ring and tree

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
References cdae6f110d and ea35af179f. Static only. Can one Rust predicate explain both
timer paths, including the 104-byte row, the empty tree and failed growth?

## Evidence

All addresses are ELF virtual addresses. Each comparison covers one
complete .eh_frame FDE, checked against the unwind index and its object
STT_FUNC. [comparison.json](comparison.json) contains the FDE records,
raw byte differences, object symbols and addends, decoded destinations,
data bindings, residual disassembly and both unwind records.

| Scan | VecDeque retain loop and callback sites | Ring predicate | ExtractIf::next call and body | Quorum |
|---|---|---|---|---|
| 0x4de0540 | 0x57f1690 at 0x57f16f7 and 0x57f178c | 0x57d44d0..0x57d4aea | 0x4de0786 → 0x51520f0..0x51528fb | 0x5377df0 |
| 0x4de1d80 | 0x57f14a0 at 0x57f1507 and 0x57f159c | 0x57d3eb0..0x57d44cd | 0x4de1fc6 → 0x51515f0..0x5151dfb | 0x53779c0 |

The scans use displacement offsets +0xbb and +0x247. The ring loop was
[previously compared with a stand-in](../RE-001-i3917-bridge-retain-predicates/README.md).
The [tree trace](../RE-008-digest-quorum-store-115/README.md) and
[flat append](../RE-017-node115-replay-flat-queue-row/README.md) supply the
initial layout hypotheses. The probe now compares both timer computations,
the conditional push, removal or retention, and all cleanup paths together.

Both representations take the f64 delay indirectly from context +24. They
use slots 0x64e0f70, 0x64e0f78 and 0x64e0aa0, bound to 0x15ed960,
0x162a9a0 and 0x16290d0. The compiled expression converts the duration to
nanoseconds, caps at i64::MAX and uses checked Chrono addition. The
12-byte fallback at 0x4679d0 equals the object NaiveDateTime::MAX.
The first comparison word is signed, the remaining two unsigned.

* At or after the primary deadline the key goes to the quorum lookup.
  First word 0x8000000000000001 skips queue insertion. Both outcomes
  remove the timer. There is no secondary budget charge on this path.
* Before that deadline the second computation uses 60.0 at 0x459718.
  At or after this second deadline, unsigned count below budget increments
  the count and removes the timer without a push. Otherwise it stays.
  The tree removes via 0x4d31c60. The ring returns false for removal.

On a selected result the once check at 0x64f01d8 belongs to the cell at
0x64f01c0, with initializer 0x1568de0. The cold path uses 0x63fe250
(table +32 resolves to 0x155fd80), 0x63fe278 (once.rs 219:20) and
0x5c87d50. See [argument cache](../RE-009-node115-maintenance-argument-cache/README.md).
The subsequent read at registry +88, the registry and an owning iterator
enter 0x5b7a830. Its output passes to 0x4dc0330. The new row has key at
+0, the latter result at +8, the preserved second map at +40 and digest
at +72. Both growth slots, 0x64e5110 and 0x64e5120, resolve to 0x43bc210.
At 0x43bc236 and 0x43bc23c this passes alignment 8 and stride 104.

The second ring initially missed by three bytes. Making payload drop
independently addressable moves the cleanup pointer adjustment before the
growth call and changes the cleanup symbol from Row to Payload. Compare
0x57d49ee and 0x57d4aad (row base to 0x57d8f70) with 0x57d43cb,
0x57d43d3 and 0x57d4490 (row +8 to 0x57e5b20). Both ring paths also
use 0x57d86d0 and 0x57d8190. The tree has separate glue at 0x51b0710,
0x51b2160 and 0x51b1a10. All four LSDAs agree with the respective object.
The CIE and CFA agree after resolving personality to 0x5cad7b0 and
allowing four trailing DW_CFA_nop bytes on the first ring object.

## Implementation and comparison

[timers.rs](timers.rs) is an independent layout probe with opaque Rust
boundaries for quorum, remapping, collection, initialization and growth.
It reuses the MIT support crate and locked Chrono 0.4.38 from the
[retain probe](../RE-001-i3917-bridge-retain-predicates/probe/Cargo.toml).
The object sections are saved untouched as tree.bin, ring.bin and
payload-ring.bin. Only actual four-byte PC32, PLT32 and GOTPCREL fields
are excluded in the third column. No other bytes receive a mask.

| Body | Raw equal | Equal outside relocations | Differing outside relocations |
|---|---:|---:|---:|
| 0x51520f0 | 1903/2059 | 1898/1939 | 41 |
| 0x51515f0 | 1904/2059 | 1898/1939 | 41 |
| 0x57d44d0 | 1429/1562 | 1406/1446 | 40 |
| 0x57d3eb0 | 1431/1565 | 1409/1449 | 40 |

Zero raw-equal, zero relocation-qualified, four unmatched. The two
trees share a single build body. No window registered or gate requested.
Every residual byte is inside two short straight-line sequences.

1. At tree +0x595 or ring +0x291, the native conditional move targets
   RSI before copying into R9. The object copies first and selects into
   R9. Checking both root cases gives R8 zero, R9 zero for a null root
   and the input length otherwise, with RDI and RSI both the presence bit.
2. At tree +0x63c or ring +0x4c0, the two versions load the second map
   and digest in opposite orders. The native code also spills the digest,
   while the object spills the second map. Tracking all six SIMD chunks
   produces the same source offsets for each final row slot. This check
   concerns the constructed row. It does not equate scratch bytes or
   establish whole-function identity.

## Cleanup chain

The same source now ties these predicates to nine complete FDEs already
allocated to Foundation. The earlier [harness census](../RE-002-node115-harness-rematch-04/README.md)
left the type of 0x51b0710 unidentified. The call here on failed growth,
the +8 offset in the second ring, and the two nested map drops support
a row containing two maps at +8 and +40. These are layout constraints.
The digest, the 72-byte value and the original Rust names remain inferred.

| Rust operation | Native starts | Raw per copy | Equal outside relocations per copy |
|---|---|---:|---:|
| Drop row | 0x51b0710, 0x57d8f70 | 338/362 | 334/334 |
| Drop payload | 0x57e5b20 | 338/362 | 334/334 |
| Drop 20-byte key map | 0x51b2160, 0x57d86d0 | 164/171 | 163/163 |
| Drop 32-byte key map | 0x51b1a10, 0x57d8190 | 148/155 | 147/147 |
| 20-byte key dying_next | 0x51dda90 | 906/938 | 906/906 |
| 32-byte key dying_next | 0x51dfbc0 | 906/938 | 906/906 |

Taking both IntoIter::next function pointers keeps dying_next addressable.
Without these uses the 16-unit probe produced 159, 43 and 39 bytes for
the row and two map drops, respectively, with BTreeMap::drop outlined.
The pointer exports leave all three predicate object bodies unchanged.
With the exports the seven drop bodies match at 16 codegen units. Their
dying_next symbols select the two 938-byte bodies in a separate two-unit
build after stripping the object section prefix and LLVM local suffix.
These builds do not demonstrate a common link. Swapping those same-size
iterator bodies leaves 230 differences outside relocations each way.

Both row drops and the payload drop call 0x51dda90 twice (displacements
+0x97 and +0x137). The unwind path at +0x158 uses the corresponding
20-byte key map drop, which calls the same iterator at +0x97. The
32-byte key map drops instead reach 0x51dfbc0 at +0x87. That specialization
also supplies rows to the [remapper](../RE-017-node115-flat-remap-iterator/README.md).
The tree leaf and internal allocation sizes are 0x400 and 0x460 for
the first and 0x488 and 0x4e8 for the second. Both use sdallocx through
0x64df4a0 → 0x635de30. Each iterator binds two navigate.rs Locations
(600:48 and 198:39) including their file pointer relocations and
unwrap_failed through 0x64df830 → 0x1680c10.

[cleanup.bin](cleanup.bin) holds each of the six distinct object bodies
once. The cleanup records in comparison.json give offsets, full lengths,
hashes, actual relocation fields, targets and unwind comparisons. All
nine qualify outside relocations. All nine unwind records agree under
the same personality binding. No new byte credit is claimed for these
helpers, including copies or the [previously linked iterators](../RE-002-node115-wave20-mono-link/README.md).

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Capstone
5.0.7 and pyelftools 0.33. [offline.log](offline.log) records exact build
flags, controls and hashes. The temporary shared library is only a ThinLTO
build vehicle. Neither it nor captured code is loaded. Cargo reports the
vendored Chrono cfg(bench) warning. All three profiles build twice.

```sh
d=research/work-items/RE-009-abci-replay-timers
python3 -u "$d/measure.py" >work/timers.log
cmp "$d/offline.log" work/timers.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_digest_quorum_store_115
make verify catalogue-check
```

Changing 60 to 61 preserves both object instruction streams but fails
literal binding. Making primary expiry strict or allowing count equal
to budget changes non-relocation bytes. The checker rejects each flipped
displacement, a changed row source register and a truncated LSDA.

The map element types, registry prefix and digest name remain inferred.
The verifier checks call roles and native destinations without claiming
callee, complete vtable, linked data or linked unwind identity. Moving the iterator into an upstream crate left the same conditional
move. A separate Selection conversion method also changed stack size.
Next check the effect of the actual quorum return type on the payload
moves, and test whether the two differing scratch stores are dead along
the normal and exceptional successors.

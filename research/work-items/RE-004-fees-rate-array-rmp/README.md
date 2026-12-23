# RE-004 #3913 FeeRateMapSerde MessagePack array writers

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 74b44183a4. Can one fixed array model explain both unequal extents
in [the earlier tuple build](../RE-004-fees-rate-tuple/) and the lower
address copy family in the [inventory](../RE-004-node115-fees-function-inventory/)?

## Evidence

Change types: non-ui

Proof of change: [Two-build comparison](census.json) and [raw object bytes](bodies.bin).
The 425 and 487 byte results remain in the original packet. When this
packet was brought onto main (2026-12-22) 0x52f6ef0 and 0x52f88e0 had
already been closed by RE-004-node115-m-fees-a and RE-002-node115-i11389-a.
The fees-p01 shard closed 0x226b810 on 2026-12-23. Those registry rows stay, and all
three comparisons here are independent confirmations without credit. The array builds give the following
complete FDE and post-ThinLTO STT_FUNC comparisons. Addresses are ELF VAs.

| Range | FDE | Direct sites | Raw equal | Bound fields | Status |
|---|---|---:|---:|---:|---|
| 0x52f6ef0..0x52f71f4 | 0xf6635c | 4 | 737/772 | 11 | owned |
| 0x52f88e0..0x52f8b84 | 0xf6643c | 5 | 638/676 | 11 | borrowed, inline header |
| 0x226b810..0x226b990 | 0xcf1588 | 5 | 356/384 | 9 | borrowed, header call |
| 0x2276490..0x2276794 | 0xcf1e88 | 4 | 738/772 | 11 | excluded owned twin |

Test results: [Static replay](offline.log) checks two independent target
directories per profile. All 1,708 non-field bytes in the three selected
windows agree. The 31 four-byte compiler operands are PLT32 calls or PC32
references to the error message, each with addend -4. The verifier places
each from its bound VA in a scratch copy. Every byte then agrees, including
the 23 field bytes already equal in the raw comparison. Displacing any
binding by one, shifting either extent by one or flipping any of 14,656
target bits fails equality. The twin passes its own comparison and receives
no credit. The full FDE scan finds no other matching starts under these masks.

Runtime logs: [Offline Rust test](tests.log) of [checks.rs](checks.rs), adapted
from the tuple packet, checks 702 encodings over requested capacities 0..38
inclusive, both writer shapes, all three byte modes and three sets of bit
patterns including negative zero, subnormals, infinities and NaNs. The
reserved name fails without output on both writers. Dropping or exchanging
lanes changes the bytes. No captured code runs.

## Observations

The census scans direct E8 callers in .text and decodes from their FDE
starts. All 18 sites pass a 15-byte FeeRateMapSerde name from 0x929be6
or 0x5f70d5. For example, 0x276505f inside 0x2764f60 and 0x28b8665 in
0x28b84f0 call the short writer. Both length-10 and name equality are
required to reach the _ExtStruct error with text "expected i8 and bytes"
at 0x9205ed or 0x5e90b9. Neither observed name takes it.

At 0x226b855 the serializer byte at +12 is compared with 2. The equal
arm fetches the first binary64 before calling 0x25e7940 with length 4
at 0x226b874. The other arm calls at 0x226b8ae before loading the lane.
The first write goes to 0x25e85a0 at one of two sites. Further loads at
+8, +16 and +24 feed three calls to that same writer. Success continues
to 0x22997f0. At 0x52f88e0 both paths inline the 0x94 header, retaining
five write_f64 sites. The owned writer tests +28, emits the first three
0xcb markers and big-endian payloads inline and calls 0x4e38010 for
the fourth. These match the [independent wire observations](../RE-005-node115-fee-rate-map-wire/).

## Inference and limitations

[rates.rs](rates.rs) uses serde on a newtype over [f64; 4]. This agrees
with the earlier [pretty JSON build](../RE-004-fees-rate-array/). TrialRates
retains the name-length branch. Other tuples exercise shared end and array
helpers without sharing the four f64 element calls. These probes and the
compiler thresholds describe a reproducing context. Original types, flags
and the economic meanings of the four positions remain unknown.

The six direct helper definitions in the 7-unit build reproduce the
earlier tuple helper bytes and their resolved calls. The 5-unit build
places five more helper definitions including the twin's 169-byte
write_f64, distinct from the selected owned writer's 174-byte callee.
The array length helper at 0x25e7940 is 670 versus 713 bytes here.
The verifier checks the other packet's [linked 713-byte result](../RE-002-node115-rmp-encode-link/)
separately. That does not resolve the build difference. No helper credit.
The records include the unwind comparisons from the earlier verifier.
Simple frames agree outside the CIE pointer and PC, including the 24-byte
CIE. For tuple end, exception tables and CFI programs agree after LSDA
placement and ignoring trailing DW_CFA_nop padding. Personality resolution,
transitive helper closure, indirect callers, image layout and the remaining
fees inventory stay open. No vtable reference occurs in the selected
functions. All three rows retain vendored-crates attribution. No gate change.
Next compare the different inlining at 0x419fe50 and 0x41a6090.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. The unchanged
[locked harness](../RE-004-node115-fee-day-parent-owned-rmp/harness/)
uses serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.15 and tikv-jemallocator 0.6.0.
Release opt-level 3, checked overflow, ThinLTO, save-temps. Final crate
codegen units and import-instr-limit are 7 and 100, then 5 and 75.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-rate-array-rmp
bash "$p/build.sh"
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
bash "$p/test.sh" | sed '/^$/d' | diff -u "$p/tests.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

To regenerate the comparison use census.py --write, then run
`python3 -B "$p/register.py"` and `make catalogue`.

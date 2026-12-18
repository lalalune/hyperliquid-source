# RE-004 #3913 · How does FeeTrial reject an invalid expiry date?

Fees, node #115 Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Follow the three outstanding date calls in [trial-nested](../RE-004-fees-trial-nested/)
using its unchanged offline builds. The parent discovery commit was
30b53f7a614d5ee4e16312373998fccbe4fe62da. This is static evidence for
shared dependencies reached from fees. All addresses were already
registered. No additional byte credit or gate change.

## Evidence

ELF VAs with exclusive ends. These are the three calls in
0x2ce1990..0x2ce1ae4, the Date string visitor reached at 0x17e36d9
from FeeTrial's nested reader. For a separate visitor using the same
format items see [iso-calendar-date](../RE-002-node115-iso-calendar-date/).
The [foundation analysis](../foundation-chrono-parse-internal-115/)
describes the interpreter. This packet places the compiled methods
from the same build as FeeTrial, including error paths and conversion.

| Call | Inferred role | Target | Raw | Placed fields |
| --- | --- | --- | ---: | ---: |
| 0x2ce1a6f | parse_internal | 0x1620be0..0x1621728 | 2660/2888 | 70 |
| 0x2ce1a92 via 0x64e1b48 | to_naive_date | 0x1627430..0x1627af5 | 1695/1733 | 12 |
| 0x2ce1ad3 | custom ParseError | 0x18bdf30..0x18be066 | 252/310 | 15 |

At 0x2ce1a83 a null remainder pointer branches to 0x2ce1ab2 and
retains the error byte from rsp+16. A non-null pointer with nonzero
length takes the branch at 0x2ce1a8b. The LEA at 0x2ce1abe and
conditional move at 0x2ce1ac5 then select 5. Only a non-null pointer
and zero remaining length reach the calendar constructor. Its failure
bit selects the shift at 0x2ce1aca. Otherwise the high word is written
to output +4 and the first byte becomes 9.

The error visitor zero-extends SIL and jumps via 0x4b7294. The first
seven targets load lengths into R14D and literal addresses into R15.
The [log](offline.log) gives every tag, block, VA and string. Tag 0 is
out of range, 3 invalid characters, 4 premature end, and 5 trailing
input. The eighth entry reaches the internal error at 0x18be02a.
In [check.rs](check.rs), the independently compiled model rejects
1900-02-29x for trailing input, yet 2000-13-01x fails on month range
before it checks the suffix. This is consistent with the control flow
and the separate month setter at 0x1621d50. The tests exercise five
valid and nine invalid named FeeTrial records, including a leap
century, year zero, signed years and whitespace. No target execution.

## Implementation and comparison

The parser's 204-byte dispatch area at 0x46b188 uses bases +0, +28,
+108 and +124. The replay places all 51 entries and the eight error
entries and checks each branch against decoded instruction starts.
Eighteen PC-relative field setters and two GOT weekday setters match
raw. All three trim specializations reference the same 256-byte whitespace
map via 0x64dfc30. The seven weekday suffix pointers start at 0x64051a0.
The replay compares both 400-byte tables at 0x46be3b and 0x46c7c2,
733 bytes at 0x46b995 and 832 at 0x46c2a8. Three calendar closures
are distinguished by STT_FUNC size and checked at all their uses.

The comparison also follows the parser's alternate format arms through
the RFC readers at 0x161fa20 and 0x1621730 to the scanners. This checks
compiled dependencies. The eight date items do not select the RFC arms.
It extends the [RIP-relative references](../RE-002-node115-rust-chrono-parse-references/)
and [zone references](../RE-002-node115-rust-chrono-zone-references/) with
same-build code, unwind, dispatch and data comparisons. The additional
tables at 0x46b684, 0x46b6d0 and 0x46b718 contribute 51 branch entries.
The May suffix slot in the 12-entry month array at 0x64050b0 has no
relocation. The seven weekday and eleven nonempty month suffixes and
four literal pointers in the RFC3339 formats agree. The nanosecond
scanners at 0x1625550 and 0x1624bc0 select copies of scan.rs lines
35 and 45 at 0x6405240 and 0x6405228. Substituting 0x6404498 and
0x6404480 as used by parse_internal fails placed equality despite
matching line and column.

Across 44 full FDEs, 21 match raw and 23 after placement. The
[records](calldata.json) preserve both bodies, relocation fields,
dispatch destinations, data and unwind records. 14435/15227 bytes agree
raw. All 15227 agree after applying S + A - P at 224 actual four-byte
PC32, PLT32 or GOTPCREL fields. Bindings are discovery hypotheses
selected by symbol, data content and context. The verifier checks
RELATIVE destinations and bcmp and memcpy GLOB_DAT names, plus the
unwind PLT and personality. The error LSDA matches all 28 bytes at
0x1aa6a4. At 0x162ab10 the object FDE has four extra trailing zero
DW_CFA_nop bytes. Forty-one panic Locations agree in line, column
and source suffix. The build path prefixes and lengths differ.

The negative build without chrono/alloc has a 2938-byte parse_internal
with 66 fields versus 2888 and 70. It is kept whole, without padding
or truncation. The other two entry bodies still agree outside fields.
This independently supports the Item layout from trial-nested. The
original Cargo features remain unknown. The replay rejects 121816
single-bit flips, 224 shifted bindings, both shifted bounds for each
body, 84 data or unwind corruptions and 43 dynamic relocation changes.

## Reproduce

From repository root on Linux x86-64, with Python 3.12, Capstone 5,
GNU nm and rustc 1.95.0 (LLVM 22.1.2). Use the parent packet's
locked token-info-writers dependencies and trial-reader Rust model.
The two optimized ThinLTO builds share dependency artifacts and the
control build uses the original chrono 0.4.38 serde-only configuration.

```sh
set -eo pipefail
q=research/work-items/RE-004-fees-trial-nested
p=research/work-items/RE-004-fees-trial-calendar
bash "$q/build.sh" | diff -u "$q/build.log" -
python3 "$q/census.py" | diff -u "$q/offline.log" -
bash "$p/test.sh" | diff -u "$p/tests.log" -
python3 "$p/compare.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate with `python3 "$p/compare.py" --write`. Only independent
Rust tests run. The comparison covers the named calls and selected
descendants. Static calls and GOT loads do not prove runtime resolution.
The overflow, allocation, panic, memory comparison and unwind
implementations remain external. No independent component denominator
or end-to-end runtime claim. Next check reserve at 0x231e050 and its
growth and cleanup behavior under the same features.

# RE-005 #3929 · Timestamp, signed seconds, unsigned nanoseconds and calendar conversion

Serialization. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 01977902f9. Static comparison only. No acceptance or window changes.

## Question and observation

The [timestamp probe](../RE-005-node115-serialization-datetime-decode/)
reproduced the 579-byte caller using stand-ins for both integer readers.
Will it still match when both calls resolve to complete compiled readers
and chrono's calendar conversion in the same build?

Yes. The call e8 3f 89 4f ff at ELF VA 0x59d5f3c in the header
0x59d5ea0..0x59d6516 reaches the root below. All ranges are exclusive
at the end. [records.json](records.json) records indexed FDEs, the raw
compiler sections and symbols, target SHA-256 values, unwind programs,
instruction bytes at each operand and the checks of associated data.

| Function VA range | Raw equal | Equal outside RELAs | Fields |
| --- | ---: | ---: | ---: |
| 0x4ece880..0x4eceac3 timestamp | 554/579 | 551/551 | 7 |
| 0x5659e00..0x5659f65 signed seconds | 347/357 | 345/345 | 3 |
| 0x5821150..0x5821243 nanoseconds | 227/243 | 223/223 | 5 |
| 0x58225c0..0x58226fc short u64 | 306/316 | 304/304 | 3 |
| 0x5822490..0x58225b5 short u32 | 280/293 | 277/277 | 4 |
| 0x5822700..0x582270e invalid integer | 14/14 | 14/14 | 0 |
| 0x1628f50..0x16290ca calendar | 338/378 | 338/338 | 10 |

The timestamp +67 and +98 PLT32 fields resolve to signed seconds and
nanoseconds respectively. Their +202 and +162 operands use 0x64e6c38
and 0x64e7f70 to reach the short readers. At least nine bytes enable
the signed fast path, five enable the u32 fast path. Marker 254 and
the reserved marker use the error constructor. The signed fast path
passes expected type 2, the short u64 path passes 3. The signed
conversion adds six to unsigned type codes below six. Three compiled
error specializations converge at 0x5822700 through 0x64e6c40 and
0x64e7f78. They count once. The four jump tables at 0x928918,
0x935bcc, 0x935c14 and 0x935c24 resolve to instruction boundaries.

The +236 GOTPCREL call through 0x64dfff0 reaches chrono's
NaiveDate::from_num_days_from_ce_opt. The 401 and 400 bytes at
0x46bcaa and 0x46be3b equal the two calendar tables. Four 24-byte
Location records have matching line, column, length and filename
after explicit prefix remapping. Their pointers are checked as
object R_X86_64_64 and target RELATIVE references. Failure formatting
uses two Display pointers loaded from 0x64e0bc8 and 0x64e0270, the
30-byte template at 0x448063 and format_inner through 0x64df6e8.

## Implementation and controls

[readers.py](readers.py) combines the earlier tuple/chrono implementation
with the generic RPC fork, peer-chain slow roots, [app.rs](app.rs)
and the MIT bincode 2.0.1 varint and signed-error functions in
[the upstream packet](../RE-005-node115-serialization-upstream-seq-varint/).
Only module paths and helper names change in the extracted functions.
The harness keeps the byte order dynamic on the signed entry and
retains the address of the u32 decoder. It places the unsigned varint
in its own module. These are build hypotheses. Both negative builds
retain the exact timestamp caller and its seven field positions.
Flattening the unsigned function into the signed module gives 371
bytes for seconds. Removing the u32 pointer root gives 198 bytes
for nanoseconds. The two rejected bodies and fields are retained.

Only the 32 actual four-byte PC32, PLT32 or GOTPCREL fields with
addend -4 are masked. Object fields must be zero. Target fields must
resolve to the recorded destinations. The checker rejects individual
byte changes across all seven bodies and four tables, truncated
extents, changed CFA records and calls redirected to the lower readers
0x2935ae0 or 0x2cd79c0. No credit for the other timestamp at 0x26e2c30.

## Reproduce

Run at the repository root on Linux x86-64 with Python 3.12, Capstone 5
and rustc +1.95.0 (59807616e, LLVM 22.1.2). The Rust 2021 application
uses opt-level 3, overflow checks, v0 symbols, ThinLTO, sixteen codegen
units and saved objects. The temporary workspace uses the timestamp
lock for chrono 0.4.38 and the peer-entry lock for tikv-jemallocator
0.6.0, both frozen offline with four jobs. The repository's chrono
emits a cfg warning for bench. The remap in readers.py uses the
observed vendor path. No original build directory is required.
Initial capture used --write. The replay compares two independent
compilations and both negative variants with [offline.log](offline.log).
No captured executable or linked probe runs.

~~~sh
p=research/work-items/RE-005-node115-serialization-time-readers
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/readers.py" >work/time-readers.log
cmp "$p/offline.log" work/time-readers.log
python3 -m pytest -q tests/test_serialization_{datetime_decode,upstream_seq_varint}_115.py
~~~

## Remaining scope

One raw-equal and six relocation-qualified functions, 2,066/2,180
raw bytes and 2,052/2,052 outside fields. All seven zR frames match,
including 217 linked CFA bytes. No LSDAs or vtable operands in this
set. Formatter and panic destinations are checked, their bodies and
final linked placement remain outside the comparison. This does not
recover the original module layout. Next trace the lower specialization
from its own header and distinguish both sets of table references.

# RE-009 · Ownership during archive block conversion

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` and local storage changes.

## Which records survive a partial conversion?

Both decode arms at 0x19693ee and 0x1969b95 call 0x41d5d90 via the same
slot. The call at 0x41d5da5 reaches 0x176cc20, which constructs the
input iterator and calls 0x176ef00 at 0x176cc98. In this collector the
input stride is 304 bytes. Each successful conversion advances the output
by 336 bytes. An unwind through 0x176f062 advances the input past the
element handed to the converter. The following two stores record the
remaining input and the number of initialized outputs. The calls at
0x176f07b and 0x176f085 drop the remaining source and the constructed
prefix. This supports the signed wire to checked envelope interpretation
and independently distinguishes the two element layouts.

The point and range task entries 0x2b2be60 and 0x2b230d0 lead to distinct
cleanup chains. The range worker also drops a vector of height and row
pairs via 0x26a7a70. The receipt drop at 0x2310540 releases the topics of
each 80-byte log and passes the address at +0x30 to the payload's vtable.
The individual log drop at 0x2309a30 agrees.

## Dependency control and comparisons

The [archive join probe](../RE-009-node115-archive-joins/probe.rs)
is built unchanged. The only different lock entry is bytes 1.11.1 in
place of 1.12.2. In 1.12.2 the drop takes the field value. This produces
seven mismatching instruction bytes in a 239-byte function, preserved in
[the negative control](bytes-1.12.2.json). In 1.11.1 it takes a mutable
reference. The full log and receipt drops now match. This establishes a
compatible implementation for the tested paths. It does not uniquely
identify a crate release. No production version changes here.

The packet records 35 distinct complete FDEs, 8,052 bytes, of which
7,187 are raw equal. It includes one alloc collector and 34 core drop
specializations. Repeated target copies have separate callers. The
Rust side can reuse a single specialization. Each record binds the
whole object section to a live linked FUNC and checks all four-byte
PC-relative relocations (222 total). GOT slots, direct destinations,
imports, the four dispatch entries, the Once failure text and its Rust
source location are checked separately. All byte positions and each
dispatch entry were challenged. The 38 additional call sites are checked
against disassembled FDE instruction boundaries.

A symbol binding does not prove equality of every callee copy. The
records include differing sizes, including the converter 0x176d6c0
(5,588 versus 1,279), system drop 0x2327e80 (173 versus 431) and row
0x230e6e0 (555 versus 479 at the vector call). The checked block drop
calls a 446-byte Rust specialization even though another 429-byte copy
matches 0x4231a30. Dynamic payload vtable implementations, exception
tables, full decoder identity and full storage identity remain open.
No first-party credit or gate change.

The [wire snapshot](../RE-009-node115-archive-joins/#replaying-the-original-archive-types)
retains the previous transaction and block source digests alongside the
current inputs. It includes instructions for an isolated historical replay.

## Evidence

Change types: non-ui

Test results: Run `bash research/work-items/RE-009-node115-archive-value-ownership/check.sh`
from the repository root with Rust 1.95.0, Capstone 5.0.7 and the offline
RocksDB and Snappy inputs used in the archive joins packet.

Proof of change: [Offline output](validation.txt) includes the synthetic
RocksDB and async reader cases, object and linked comparisons and rejection
controls. Only the independent Rust reconstruction ran.

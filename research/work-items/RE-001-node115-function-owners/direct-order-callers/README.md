# RE-001 #11362 · Which writers reach the same order body?

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 094b568c5bef2108e9023ec4404817bcd19fcde1. Scope is direct-order-callers only.
Components info-api and orderbook share a serialization path.

## Evidence

The sibling direct-order-record packet identified a recursive L4 record
at ELF VA [0x25ddf30,0x25de4a9). The historical owner table says unknown.
The new direct xref census finds eight E8 sites in five complete FDEs.
The scan tests every possible E8/E9 start in .text (file offset VA minus
4096) and checks each hit against instructions decoded from the FDE start.
No E9 hit remains. Indirect calls and references outside .text are open.

* 0x22b8c90 dispatches tag 1 at +8 directly and reaches the same writer
  via 0x22959b0 with the record at +32 on the tuple path.
* 0x23f7170 passes the original record between dbOrder and priorityRate.
  The next field starts at +168 with its payload at +172. This caller
  supplies orderbook context independent of the L4 snapshot label.
* 0x22521f0 uses 0x25ddf30 at all four item sites. At 0x21f6dd0
  only the call at 0x21f6ffb does so. Its other three use 0x25ddab0.
  Both record FDEs have the same 19 ordered record displacements and
  ten common referenced field names. The latter also references four
  keys that the former inlines. See direct-order-record for the stores.

The split depends on the length at +16, with data at +8 and stride 168.
Through UINT32_MAX the high half is zero and both config paths go to
write_array_len. Above that boundary the initial capacity is 128, distinct
from the high-bit sentinel. The first buffered item gets the stack writer
at rsp+16 even in the borrowed collector. On success the count at rsp+48
is checked against UINT32_MAX before increment. The overflow branch
references 0x642c1e0, resolved to encode.rs line 525 column 17 by RELATIVE
and the local rmp-serde 1.3.0 source. These are static path observations.
No allocation or reachability for a particular application input is claimed.

## Implementation and comparison

Use the existing licensed compiled specimens in RE-005-node115-wave20-rmp-serde-a-census
and RE-002-i3929-rmp-owned-writer. Their build recipes and stand-in types
remain as documented there. No new build or two-build claim.
Each pair has 798/844 equal bytes before placement. The two input objects
differ in just four config offsets by 16. For each body replay verifies
13 four-byte relocation fields, places S+A-P with A=-4 using explicit
callee, slot, location and PLT bindings and compares all 844 bytes unmasked.
Raw exact 0/2, relocation-qualified 2/2, unmatched 0/2. Each possible
single-byte low-bit flip fails, as does directing the buffered call to
0x25ddab0. The log retains source hex, target instructions, slot addends
and the unwind jump slot. Bindings are target observations, not a
prediction of linker layout or proof of transitive callee equivalence.

## Reproduce

From repository root with Python 3, Capstone and pyelftools, static only.

```sh
d=research/work-items/RE-001-node115-function-owners/direct-order-callers
python3 -B "$d/replay.py" > /tmp/i11362-callers.log
cmp /tmp/i11362-callers.log "$d/offline.log"
```

The first log line identifies the target and tool versions. Full FDE hashes
and source blob hashes follow. No registry additions for these two existing
dependency windows. Retain a single shared DbOrder serializer candidate
for 0x25ddf30 with both consumers recorded. Its defining crate remains
unresolved. No gate, vtable, whole-ELF or runtime claim. Next check whether
the borrowed record has matching direct callers outside collect_seq.

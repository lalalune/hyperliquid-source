# RE-005 #3912 · Boxed Action reader at 0x4d3f940

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Action-wire, source base 385e3aa69b. Can the recursive Action read in
MultiSigPayload be reproduced including its allocation and cleanup?
One relocation-qualified window. The enclosing symbol belongs to
serde_core 1.0.229, so it is registered as a vendored dependency.
No first-party, helper, twin or gate credit.

## Evidence

All addresses are ELF VAs. The complete .text FDE at 0x12f2794 spans
[0x4d3f940, 0x4d42472). In the caller [0x5707dd0, 0x5708fbd), the calls
at 0x57083f6 and 0x5708608 select this start. The [previously matched
caller](../RE-010-alt-action-deserializers/) has three references with
the same shortened Box deserialization symbol. The third, 0x570894a,
instead selects 0x4d3f8c0 (113 bytes) after a null test and a load of
the six-byte field name action. This is consistent with a missing-field
error. Treating all three as the same function failed the destination
check. The [replay](census.py) checks this distinction, the earlier
caller bytes, and its literals and tables. The new build's enclosing
struct reader is 4,601 bytes versus 4,589, with different call offsets.
No same-build parent match is claimed.

The selected body passes the type key and the expectation for an
internally tagged Action to 0x56900d0. At 0x4d3fa05 the code loads the
base 0x9136b8. All 92 signed table entries select instruction boundaries
at the same offsets as the object. Entry 5 reaches 0x4d410a3, checks
ClaimRewardsAction through 0x573dd90 and stages 0x8b on success. Entry
52 reaches 0x4d41bd0 and passes MultiSigAction and three field names
to 0x56f81d0. Entry 79 calls the outlined UserOutcomeAction reader at
0x4d3fb57. See the [operand record](census.json) for every entry and
all 93 literal and 87 string-list operands, including lengths and
RELATIVE pointer resolution for the lists.

At 0x4d422e9 the 0xe2 case returns a 32-byte error. The other branch
stages a 240-byte value. The call at 0x4d423b0 requests 240 bytes
through the malloc slot. On success 0x4d423d2 copies the value, then
the code stores its pointer at output +8 and byte 9 at +0. The null
branch at 0x4d42442 passes alignment 8 and size 240 to the allocation
error routine. Cleanup at 0x4d42454 drops the staged Action and resumes
unwinding. The CIE agrees excluding its four-byte personality reference.
CFI and the 32-byte LSDA at 0x3751f0 agree, including the cleanup region.

## Implementation and comparison

[build.sh](build.sh) adapts [the MessagePack experiment](../RE-005-action-reader-4d8bd80/)
and the locked RE-010 decoder harness. In a scratch copy it retains the
outlined UserOutcomeAction read and gives only the derived Action trait
method an ordinary inline hint. This lets the Box implementation include
the tagged dispatch. Forcing inline instead gives 10,902 and 10,126 bytes.
These are sufficient compiler conditions, not recovered original attributes.

Both clean builds reproduce [the object](bodies.bin) and call comparison.
10,014 of 11,058 bytes agree raw, 9,918 of 9,918 outside 285 four-byte
PC-relative relocation fields with addend -4. Zero raw-equal functions.
The [log](offline.log) includes both extent controls, one mutation per
target byte including displacement destinations, every single relocation
omission and a shifted-entry test for every switch arm.

Of 104 calls, 67 target bodies match outside relocations in this build.
20 have separate compiled witnesses. Three RELATIVE slots resolve to
previously linked bytes for jemalloc, allocation failure and panic during
cleanup. Six memcpy calls and the unwind PLT call have verified dynamic
imports. No vtable call was found. Seven callees remain unmatched,
including Action drop at 0x4df4e50. Separate witnesses do not establish
transitive callee identity. The personality routine, deeper relocations,
external implementations, original source layout and full ELF remain
open. Next compare the drop switch and the 113-byte missing-field path.

## Reproduce

Run from repository root with a fresh output path. Linux x86-64, Python
3.12.3, GNU nm 2.42, rustc 1.95.0 (59807616e), LLVM 22.1.2. Release
ThinLTO, checked overflow, 16 codegen units, five jobs. Cargo path hashes
can affect unit placement. No linked probe or captured executable runs.

```sh
p=research/work-items/RE-005-boxed-action-4d3f940
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/aw71/clean
python3 -B "$p/census.py" work/aw71/clean > work/aw71/replay
diff -u "$p/offline.log" work/aw71/replay
python3 -B tools/byte_window_overlaps.py
```

Use --write to regenerate the comparison and --register to register
through register_census_delta and byte_windows_io. Then run make catalogue.

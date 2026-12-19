# RE-001 #3929 | Can one build bind observer teardown through buffer flush?

Foundation and shared core/std code in Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `7abdf5971da86bae50190e3923f08a02513db6b6` plus the
[parent probe](../README.md). Static Linux ELF VAs, exclusive ends.
The [single-unit probe](observer.rs) compiles the real Liner, RecordWriter and
DailyLiner modules in one unit while preserving Registration in the
locked base dependency. The clock and factor assumptions are unchanged.
The external factor is unresolved and the cdylib must never be loaded.

## One codegen unit

The parent retains RecordWriter drop but the compiler emits a 266-byte
version. In a scratch build retaining the writer, error and buffer
operations with the modules in the base dependency, RecordWriter drop
was 133 bytes. Its first call went through the GOT. The local modules
yield a direct call to Liner::writer, as at 0x154f2a7. All six object
sections now reproduce the earlier hashes from the parent,
[stream release](../../../RE-001-node115-foundation-stream-release/)
and [liner](../../../RE-001-node115-foundation-liner/) packets in a
single link. No registrations or additional denominator members.

| Start | Function | Bytes | Object raw | Linked raw | Fixed |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x154f4c0 | Observer drop | 144 | 118 | 118 | 112 |
| 0x154f790 | Optional daily writer drop | 182 | 146 | 150 | 146 |
| 0x154f5b0 | Registration drop | 79 | 63 | 63 | 63 |
| 0x154f2a0 | RecordWriter release | 132 | 96 | 104 | 96 |
| 0x154ea30 | Optional buffer drop | 133 | 105 | 108 | 105 |
| 0x1533e80 | Buffer flush | 346 | 300 | 300 | 298 |
| **Total** | | **1016** | **828** | **843** | **820** |

[Binding replay](bind.py), [records](link.json) and [log](link.log).
All 49 displacements are four-byte compiler PC32, PLT32 or GOTPCREL
relocations with addend -4. Replay checks every target destination
and linked reference, including write, errno, close, memmove, unwind,
the two full rustc paths and coordinates, and the write failure
message with its length and trailing word. It checks complete FDE
ranges, object and linked symbol extents, LSDA bytes (168) and
fixed frame payloads. All 1,016 low-bit target mutations and each
one-byte length change fail. Redirecting each of nine internal
transfers by flipping a displacement bit breaks its symbol binding.

The 0x1548bb0 constructor still differs (806 vs 909 bytes) but
references the option cleanup four times in this build. Liner::writer
is 566 vs 354 bytes at 0x14c3950. In this build the shared 173-byte error destructor
would have to serve **two** distinct 209-byte target extents, 0x14c4d00
and 0x1538380. The binding records keep these boundaries separate.
## Three codegen units

The [second build](split.json) places observer construction and release
in the liner module, retains the [diagnostics](../../../RE-001-node115-foundation-liner/diagnostics.rs)
and keeps DailyLiner::rotation and is_file reachable. A separate stream
module retains buffered I/O operations. A scratch build with construction
outside liner and without those two roots separated the error copies but
sent all four constructor cleanup calls to a 532-byte alternate option drop.
It retained the 566-byte writer. Here all four calls reach the 182-byte
option drop. The 808-byte constructor still differs from #115.

[Replay](split.log) verifies all six original object sections and the
three below against the earlier liner hashes. Both error destructors
share the object hash for 0x14c4d00. Their incoming calls distinguish
them. Each has four deallocation references and one unwind resume.

| Target | Calling functions | Bytes | Object raw | Linked raw | Fixed |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x14c3950 | RecordWriter release | 354 | 316 | 315 | 310 |
| 0x14c4d00 | RecordWriter release | 209 | 189 | 189 | 189 |
| 0x1538380 | Optional buffer drop and flush | 209 | 189 | 189 | 189 |

All nine FDEs in this link cover 1,788 bytes with 1,522 raw object
and 1,532 raw linked bytes equal. The 1,508 fixed bytes agree, as do
the fixed frame payloads and 232 LSDA bytes. All 70 displacements are
checked. Each of 13 transfers between these nine functions rejects a
one-bit redirect. Redirecting each of the three target calls to the
other 209-byte function also fails. The same low-bit and length checks
apply to every body. These measurements replace the six-body result
for this build. The repeated bodies get no additional credit.

**Unresolved buffer copy.** Two linked optional buffer destructors
have the same name and size. Both calls from RecordWriter resolve to
one of them. Lazy acquisition also calls that same copy. In #115 this
last call at 0x14c3a1b goes to 0x14c48d0, distinct from 0x154ea30.
Both target bodies agree with the same object outside the seven
displacements and resolve to the same destination vector. Replay
records this collision and holds 0x14c48d0 outside the nine. There is
no one-to-one assignment for the whole link.

The writer's other boundaries include 0x15b6b70 (292-byte open) and
0x14c3ac0 (103-byte failure closure). Their symbols, extents and
incoming operands are checked. Their bodies are held out. Imported
implementations, global placement, CIE and personality identity and
runtime effects remain open. Next separate lazy acquisition from
record release while retaining both error copies. No identity or
other gate requested.

## Four codegen units

The [four-unit probe](twins.rs) keeps the same inputs, including the
external factor, but separates the observer constructor and release
roots from lazy acquisition. The release module retains buffer drop,
error drop and flush as well as the observer and record writer. All
three constructor and release layouts use the same 608-byte witness.
The earlier build inputs and raw comparison files remain in this packet.

The [four-unit record](twins.json) and [replay](twins.log) distinguish
the two buffer drops by caller. At 0x14c3a1b the lazy writer reaches
0x14c48d0. The two release calls at 0x154f2c9 and 0x154f2fd reach
0x154ea30. These are different linked addresses. There is a third
133-byte symbol in this build. It earns no credit. All three attempts
to redirect these target calls to the other buffer copy fail.
Both selected drops resolve to 0x1533e80 and 0x1538380, while release
still reaches 0x14c4d00 directly. The two error destructors remain
distinct. Replay checks the fourth error call from 0x14c48d0 as well.

| Additional target | Function | Bytes | Object raw | Linked raw | Fixed |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x14c48d0 | Optional buffer drop used by lazy acquisition | 133 | 107 | 107 | 105 |
| 0x15b6b70 | OpenOptions::open | 292 | 256 | 256 | 256 |

The open path binds the 42-byte NUL diagnostic and its trailing words,
the CStr conversion and allocator slots, memcpy, unwind and three
sysroot destinations. The latter comprise open_c at 0x5c97060 (454
bytes), the address taken at 0x5c810e0 (33) and allocating C string
handling at 0x5c78c10 (184). Their reference kinds, linked symbols and
extents are checked. Their bodies are outside this comparison.

This link covers **11** functions and 2,213 bytes. Of those, 1,885
raw object bytes and 1,896 raw linked bytes agree. All 1,869 fixed
bytes, 86 four-byte fields, fixed frame payloads and 264 LSDA bytes
check. Replay again rejects each single low-bit flip, extension,
truncation and each of 17 internal redirects. The totals overlap
the earlier builds. None are new registrations.

The 103-byte open failure closure still has a binding discrepancy.
At displacement +85 its target is 0x14c4d00. In this link it calls
a third, 173-byte error destructor instead of the 209-byte copy used
by release. The replay requires that mismatch and excludes the
closure. Constructor cleanup binds at all four sites, but the body
remains 808 vs 909 bytes. The next open question is whether the
cold path can use the release error copy while preserving the buffer
split. No ownership, identity or progress gate changes follow.

## Binding the cold open failure at 0x14c3ac0

Reference revision `5b75fa47b95c32c2886c75532a326a384631fcd3`. In the
[additional four-unit build](failure.rs) the Liner implementation from
`src/node115-base/src/liner.rs` passes the borrowed path and owned error
to a cold function in the release module. The outer retention function
also takes the address of the I/O error destructor. This is a compiler
experiment. Neither module organization nor retention is inferred as
original source. The earlier builds and their recorded failures remain
unchanged.

The [complete comparison](failure.json) checks the two bodies below in
addition to all eleven above. Both are existing registrations. The new
evidence is that one linked build satisfies the call and address
constraints together. It uses the [diagnostic](../../../RE-001-node115-foundation-io-diagnostics/)
and [liner](../../../RE-001-node115-foundation-liner/) object digests
and operand destinations as independent expectations.

| Target | Function | Bytes | Object raw | Linked raw | Fixed |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x14c3ac0 | Open failure | 103 | 74 | 71 | 71 |
| 0x1500960 | Borrowed name display | 23 | 19 | 19 | 19 |

The call at 0x14c3a57 enters the diagnostic. Its unwind call at
0x14c3b14 now reaches the same 209-byte destructor as 0x154f2a0.
Redirecting either to the equal-sized buffer error copy fails. The
diagnostic takes 0x1500960 by address at 0x14c3acf. That formatter
jumps through 0x64df720 to 0x167fa70. The other slots select I/O
error display, panic formatting and cleanup panic. The six format
bytes at 0x4304a5 agree. The panic Location differs. The two records
are checked separately against their files and line and column,
including `base/src/liner.rs` 75:29 at 0x63f8e10 in the node.

[Replay](failure.log) covers 13 FDEs and 2,339 bytes once, including
1,978 raw object and 1,983 raw linked equal bytes. All 1,959 fixed
bytes, 95 four-byte fields, 20 internal references (including the
formatter address), fixed frame payloads and 288 LSDA bytes check.
Each target byte flip, extension and truncation is rejected. The
constructor remains 808 vs 909. The display and error destructors
stay dependencies. This result changes no denominator or gate.
Nested sysroot code, the differing Location, observer construction,
CIEs and whole-image layout remain open.

## Reproduce

Use the [driver packet](../../README.md) tool versions and its two
independent locked dependency builds, then from repository root run

```bash
set -eu -o pipefail
p=research/work-items/RE-001-node115-driver-timing/observer/linked
w=work/driver-timing
for x in a b; do
    bash "$p/build.sh" "$w/deps-$x" "$w/linked-$x"
    python3 -B "$p/bind.py" "$w/linked-$x" | diff -u "$p/link.log" -
    bash "$p/build.sh" "$w/deps-$x" "$w/split-$x" split
    python3 -B "$p/bind.py" "$w/split-$x" --split | diff -u "$p/split.log" -
    bash "$p/build.sh" "$w/deps-$x" "$w/twins-$x" twins
    python3 -B "$p/bind.py" "$w/twins-$x" --twins | diff -u "$p/twins.log" -
    bash "$p/build.sh" "$w/deps-$x" "$w/failure-$x" failure
    python3 -B "$p/bind.py" "$w/failure-$x" --failure | diff -u "$p/failure.log" -
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

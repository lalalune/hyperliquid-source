# RE-008 #3926 | RPC connection timeout

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Built against `4a3e62b119d8a375f606a7e35a752dcd68d77d70`. All addresses are ELF
virtual addresses with exclusive ends. Only independent programs ran.

## Result

The [clocked writers](../RE-001-node115-clocked-writers/offline.log) had
a 1,101-byte candidate for the 1,151-byte body at 0x50e62e0. The
[borrowed RPC reports](../RE-008-i3926-borrowed-rpc-reports/) matched
the other two rows but measured 1,178 bytes for this one. Both prior
results remain reproducible. The new [Rust row](row.rs) carries a borrowed
socket record and finishes a line in the serializer's byte buffer.

| Placement | Span | Equal as stored | Fixed bytes equal | Four-byte fields | Exception ranges |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x50e62e0 to 0x50e675f | 1,151 | 1,059 | 1,047 / 1,047 | 26 | 6 |

The [registry](../../byte-windows/consensus-rpc-timeout-record.json)
adds one foundation window following the existing line-writer allocation.
No additional credit for the clock, address formatter or helpers. The
[line-framer inventory](../RE-008-line-framer-census-115/evidence.json)
has 90 of 96 starts in equal-extent windows at this base with this change,
covering 74,592 bytes. This leaves 0x50e0970 and five other writers with
distinct records. No component gate changes.

## Field order and lifetime

[The caller checks](verify_timeout.py) follow the path from 0x5a77350.
The server copies two 16-byte chunks of the socket from the peer through
stack +0x1080 and +0x1090 into +0x170 and +0x180. It stores the address
of the 24-byte label at 0x93b663 and the length at +0x190 and +0x198.
Three words of text from +0xba0 start at +0x1a0. At 0x5a78368, RDX
points at +0x170. The caller tests the string capacity after the call.
For nonzero capacity it reloads the data pointer and calls through
0x64df4a0 at 0x5a78384. The record stays borrowed across this call chain.

The clock at 0x4e3f110 saves a 12-byte time at stack +0x78 and the
record pointer at +0x88. Its call at 0x4e3f26c takes the time and
reference pair. The writer reads the reference at +16. The label's
pointer and length at +32 and +40 go first. The call at 0x50e642b
takes the address at +0. The string's pointer and length at +56 and
+64 go last. The emitted order for one synthetic input is

```json
["1970-01-01T00:00:00",["Rpc connection timed out","192.0.2.5:0","ok"]]
```

The implementation assumes valid Rust socket values and supplied UTF-8
messages. It does not infer the error type, elapsed time, negotiation
rules or the server's decision to close the connection from this row.

## Newline and placement

[The line helper](line.rs) borrows a Vec exclusively. The private constructor
takes its pointer before the capacity check. When the length equals the
capacity, the branch at 0x50e6584 reaches the reserve call at 0x50e670b
and reloads both pointer and index. With spare capacity the earlier
pointer remains valid. Both paths store one LF at 0x50e658a. The code
initializes that byte before publishing the extended length. The linked
line sink is the existing 171-byte implementation at 0x14c37f0.

[The build](build.py) starts with the licensed
[tuple workspace](../RE-012-node115-tuple-line-writers/probe/) and the
[incoming stream preparation](../RE-008-i3926-incoming-stream-writer/build.py).
The stock program uses String::push. In the comparison copy, only the
generic put routine and its private line helper replace the finalization
path. Serde retains its ordinary tuple and socket implementations.
serde_json 1.0.154 gets an inline-never annotation on collect_str at line
410 in the temporary copy. One node codegen unit and ThinLTO keep the
socket serializer shared with a second user. The node and final link use
`-Cllvm-args=-enable-load-pre=false`, disabling partial redundancy
elimination of loads. The compiler consumes neither the capture nor a
mask or match score.

The checker binds each entry to a complete function section and frame.
Every relocation needs the designated instruction offset, role, kind,
width, zero placeholder and addend -4. It verifies placement at both
the tested program and pinned node addresses. The checks include the
316-byte time formatter, 552-byte escape routine, 684-byte socket
element, its two 9-byte address adapters, panic locations, tables and
the 142-byte line reserve with its 233-byte growth helper. Paths in
source locations can have different prefixes. Only [the row](writer.bin)
and [its placement record](records.json) are registered here.

| Build | Parent | Writer | Observation |
| --- | ---: | ---: | --- |
| One node unit, load PRE disabled | 507 | 1,151 | Tested and retained applications give identical writer evidence |
| One node unit, default load PRE | 507 | 1,148 | First divergent register choice near the string element |
| Twelve node units, load PRE disabled | 516 | 1,178 | Parent matches all 472 fixed bytes, 11 fields and three exception ranges |

The last build reproduces the parent independently. None of these builds
has both exact functions together. The JSON reserve at 0x5963a10 remains
127 versus 142 bytes in the one-unit link. The line sink's file accessor
and flush calls have verified destinations but their bodies remain outside
this claim. A next step is to preserve the shared socket element while
separating the clock's date-roll decision into its own compilation unit.

## Reproduction

Use Linux x86-64, Rust 1.95.0 with LLVM 22.1.2, Python 3.12.3, Capstone
5.0.7 and pyelftools 0.33. Run from the repository root with the offline
Cargo dependencies available.

```sh
packet=research/work-items/RE-008-i3926-rpc-timeout-record
sha256sum --quiet -c "$packet/inputs.sha256"
(cd "$packet" && sha256sum --quiet -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B -u "$packet/build.py" --repeat --controls
GIT_CONFIG_GLOBAL=/dev/null CARGO_NET_OFFLINE=true python3 -B tools/run_tests.py tests --only test_rpc_timeout_record_115.py
python3 -B tools/byte_window_overlaps.py
make catalogue-check
```

[The offline log](offline.log) records four test links and one retained
application. Each test link runs [five Rust checks](check.rs). The
[independent fixture](fixture.py) formats 789 records including mapped and
scoped IPv6, both port endpoints, control characters, Unicode, a leap second
and lines around 128 bytes, 16 KiB and 64 KiB. All 330,800 output bytes
agree. Before LF, 18 buffers are full, nine have one spare byte and 762
have more. There are 2,864 output limits including exact fit and success
with one byte left. These exercise a fallible JSON sink and the final LF
separately. File tests cover normal writes, disabled output, rejected
serialization and date rotation. The probe does not simulate a live
connection or run the captured server.

[The regression tests](../../../tests/test_rpc_timeout_record_115.py) also
mutate every object byte, each of six properties on all 26 operands, the
order and count of operands and the body bounds. They compare frame
metadata and require one interval with both evidence hashes. Rebuild with
`--write --repeat --controls` only to regenerate the object and record
from source. [Input hashes](inputs.sha256) bind the earlier proof modules,
sources and manifests used for this replay.

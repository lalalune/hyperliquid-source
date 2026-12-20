# RE-008 #3926 · Incoming TCP stream records

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 0e0aa658fc. Addresses are ELF VAs with exclusive ends.

## The previously unequal row

The [original comparison](../RE-008-node115-stream-json-row/) produced
1,245 bytes for the 1,243-byte writer. [stream.rs](stream.rs) models
its 80-byte payload as a label slice, 32 input bytes and a socket address
at offsets 0, 16 and 48. The timed row adds 16 to these offsets. The
producer at `0x5a77350` selects `Incoming tcp stream` and calls the
clocked writer at `0x5a777dc`. That writer calls the row at `0x4e3f05d`.

| Measured body | Raw equal | Equal outside fields | Placed |
| --- | ---: | ---: | ---: |
| Foundation row 0x50e5ae0–0x50e5fbb | 1,147/1,243 | 1,135/1,135 | 1,243/1,243 |
| Socket element 0x51148e0 | 587/684 | 584/584 | 684/684 |
| Clocked caller 0x4e3eed0, separate build | 519/561 | 517/517 | 561/561 |

Only the first row is [newly registered](../../byte-windows/consensus-incoming-stream-writer.json).
[The compiler section](row.bin) contains the full STT_FUNC, including its
cleanup paths. [The measurement](records.json) includes every unchanged
byte difference, field, frame program and exception range. The 27
zero-filled PC32, PLT32 and GOTPCREL fields all have addend −4. Each
receives the endpoint minus its field VA minus four. All 292 instructions,
the unwind program and six call-site ranges agree with the target.
No instruction is reordered or patched in the object.

The address of the fixed-width input is computed at `0x50e5c3c`. The
array state becomes 2 at `0x50e5c40`. The call through `0x64e4d08`
receives 66 bytes of scratch, 32 input bytes and a zero flag. The result
preserves leading zeros. The element call at `0x50e5cdf` uses row offset
64. The writer stores LF at `0x50e5dcd` and calls the timed append at
`0x50e5de3`. The meaning of the 32 bytes is unknown.

## Source and controls

[The build](build.py) starts with the MIT
[tuple writer workspace](../RE-012-node115-tuple-line-writers/probe/).
In the temporary copy, it keeps `put` out of line and inlines its
clocked wrapper. The first test link uses standard Serde and serde_json.
Both links expose the private formatter from the repository's licensed
impl-serde 0.4.0 copy by changing visibility only.

For the comparison link the temporary Serde 1.0.229 tuple trait gains
[a field selection method](project.rs). The default borrows the chosen
field and delegates to the usual element writer. The temporary
[serde_json 1.0.154 implementation](compact.rs) first writes the separator,
selects the field, then updates the array state. The only selection is
the pure borrow `|row| &row.key`. This reproduces the timing of the
address computation. The comparison also keeps `collect_str` out of line
and raises LLVM's dead store elimination walk limit from 90 to 256. This
lets LLVM remove the initial state byte overwritten before the socket
call. These choices describe a source model. They do not identify the
original dependency graph, source or compiler options. The vendored trees
in the repository stay unchanged.

The [offline log](offline.log) includes three additional builds.

* Ordinary element selection with the same optimization settings produces
  1,243 bytes with 20 unequal fixed positions at offsets 332–351.
* The default walk limit restores the two-byte state store at +0xdd and a
  1,245-byte function.
* A 31-byte field changes the hex arguments to 64 and 31, and the writer
  becomes 1,236 bytes.

## Cross-checks

[match.py](match.py) follows both the clocked and deterministic Rust calls
to the same row in the test executable. The [socket replay](../RE-008-node115-stream-socket-element/)
checks two users, both address families, two tables, four methods and
the shared escaper. The test link also resolves the two equal-looking
Display adapters to different IPv4 and IPv6 slots. The
[hex operand inventory](../RE-002-node115-rust-impl-serde-hex-bindings/)
binds 15 fields of the 398-byte formatter at `0x2eabb50`, including the
digit table, assertion text, panic calls and six source locations. The
comparison checks filename suffixes and coordinates. Build path prefixes
differ.

Together the object comparisons in one link span 18 distinct functions,
4,218 bytes and 122 fields, counting escape once. [clock.rs](clock.rs)
separately reproduces the [561-byte caller](../RE-008-node115-clocked-consensus-records/)
with this payload. Its source offset in the measurement refers to that
earlier packet's `bodies.bin`. The clocked and hex frame comparisons allow
four extra final DW_CFA_nop bytes. The linked caller measures 552 bytes
and the separate caller build emits a 516-byte row. The two growth
helpers in the test link measure 127 bytes against 142 in the node.
No single-link caller match, network behavior or gate change is claimed.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7
and pyelftools 0.33. The links use O3, overflow checks, PIE, ThinLTO,
one node codegen unit and cached dependencies. The separate clocked
object uses eight units. Only independently compiled [Rust tests](check.rs)
run. They use temporary files and construct addresses in memory. No
socket is opened and no captured binary or retained probe is executed.

```sh
p=research/work-items/RE-008-i3926-incoming-stream-writer
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B -u "$p/build.py" --repeat --controls
CARGO_NET_OFFLINE=true python3 -B tools/run_tests.py tests --only test_incoming_stream_writer_115.py
```

The initial generation added `--write`. The two serializers produce
identical outputs for 2,048 fixed-time records and a separate escaping
case. The 305,152-byte stream covers every byte value in each position,
eight address forms, the 21- and 58-byte formatting limits, mapped IPv4,
scope and port boundaries. The live-clock check also rotates the file
and exercises a second socket writer. [Negative tests](../../../tests/test_incoming_stream_writer_115.py)
alter every row byte, both extents and all six attributes of every field.

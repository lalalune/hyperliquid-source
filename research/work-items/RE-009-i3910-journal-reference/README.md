# RE-009 #3910 · Contract journal references

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. All execution used independently built offline Rust tests.

The [previous placement](../RE-009-i3910-journal-placement/) predicts the
caller operands from outside references. The
[reference audit](../RE-009-i3910-storage-reference-check/) at
`5a8dd2bcae9754ab69a95107be844da4539a318b` found that nine of those
destinations differed from the compiled callees in the original probes.
In particular, both probes emitted a 171-byte hex encoder.

## Evidence

The [two new compiler records](records.json) account for **38/38 direct
fields**, including 21 functions, four constants, 11 symbols and two source
locations. The caller bytes in [unplaced.json](unplaced.json) come from
ET_REL objects. Each compiler relocation occupies four zero bytes.
[link.py](link.py) separately checks that these exact inputs, field types
and referents agree with the disjoint placement and applies its predicted
destinations. All 1,542 bytes then match without masks. Both functions were
already counted. No new windows or progress credit is requested.

| Caller FDE, exclusive end | Unplaced equal | Outside fields | Direct references | Placed equal |
| --- | ---: | ---: | ---: | ---: |
| JSON line `0x38dc850..0x38dcc9d` | 1,006/1,101 | 997/997 | 26/26 | 1,101/1,101 |
| Stored code `0x3916360..0x3916519` | 397/441 | 393/393 | 12/12 | 441/441 |

All offsets below identify the start of a relocation, relative to the
caller FDE. The [old fields](legacy.json) are the nine `other` entries
from that revision of the audit.

| Caller | Offset | Destination | Compiled referent | Old B | New and target B |
| --- | --- | --- | --- | ---: | ---: |
| JSON | `+0x55` | `0x3d3f240` | Alloy FixedBytes serialization | 109 | 239 |
| JSON | `+0x163` | `0x4592490` | const-hex encode_inner | 171 | 387 |
| JSON | `+0x201` | `0x38f6c90` | std::io::Error cleanup | 170 | 206 |
| JSON | `+0x29b` | `0x14c37f0` | buffered append and timed flush | 6 | 171 |
| JSON | `+0x322` | `0x43cd0e0` | 64-bit Debug formatting | 164 | 421 |
| Stored code | `+0x89` | `0x4592490` | const-hex encode_inner | 171 | 387 |
| Stored code | `+0x9e` | `0x41c6110` | rmp::encode::write_str | 507 | 1,270 |
| Stored code | `+0xf1` | `0x4199e30` | rmp-serde serialize_bytes | 62 | 332 |
| Stored code | `+0x147` | `0x43cd0e0` | 64-bit Debug formatting | 164 | 421 |

## Reconstruction and controls

* [frame.rs](frame.rs) inlines the key adapter and uses the REVM original
  bytes for the value. The append module implements the existing
  node115-base write and flush sequence. It retains pointer-based error
  cleanup separately from the caller's by-value cleanup. Scratch copies of
  the production writer and liner expose the two fields to that module
  and keep the lazy opener out of line. The LF helper stays in its own
  crate. The JSON build uses the LLVM inline threshold 250.
* [code.rs](code.rs) calls `serialize_bytes` directly and reaches
  rmp-serde 1.3.0's fallible Vec writer through `to_vec` and
  `to_vec_named`. A pairs entry also retains marker conversion. The
  rmp 0.8.14 build adds only `#[inline]` on `write_bin` and
  `write_bin_len` in scratch. The two hints leave their implementations
  unchanged. [The control](control.json) uses Cargo's unmodified rmp
  dependency. Its three StoredCode instantiations are 300, 465 and 593
  bytes, missing the target 441. The rebuilt 332-byte serializer calls
  the 977-byte length writer at `0x41c5d30`. The 1,270-byte string writer
  calls the 78-byte marker conversion at `0x3d52310`.
* Both probes use unmodified const-hex 1.14.0 via Alloy 1.7.3.
  The 387-byte body has the overflow location at `src/lib.rs:561:20`
  and its `+0x8a` field calls the independently emitted 319-byte SSSE3
  body at `0x47358a0`. All four fields of that body resolve to the same
  constants as the ELF. The compiler prefix remap puts registry paths
  under `/source/vendor` for the audit's existing path comparison.
* [allocator.rs](allocator.rs) supplies compile-only jemalloc bindings,
  including reallocation. Tests use the system allocator. The four tests
  cover original and analyzed bytecode, invalid delegation length, binary
  and string length transitions, JSON framing through an actual scratch
  file, and rejection of a serialization failure without an extra line.
  [check.py](check.py) rejects 56 damaged records, including substitution
  of every old callee, altered destinations and hashes, omitted fields
  and an altered const-hex line.

## Limits

[helpers.json](helpers.json) separately records 17 supporting comparisons
including repeated helpers in the two builds. Three observations reach
the same writable CPU feature cache at `0x6500098`. Its runtime value
remains unknown. The 171-byte append body's own eight fields include
five differences, at `+0x18` and `+0x5d` for the opener, `+0x51` for
the gate, `+0x65` for buffer flushing and `+0x94` for the cold write.
They remain open. The existing audit's `code` test checks size, masked
bytes and candidate membership. Its [deep comparison](../RE-009-node115-storage-4of4-dec24-raw-equal-wave3/deep.py)
uses direct calls to distinguish duplicate functions. A unique body can
pass even when deeper references differ.

The Debug formatter is the compiler's usize form here. The registered u64
form has the same code on this target. These probes establish a working
code generation context. The historical Rust types, package graph, exact
compiler profile, all transitive references and complete ELF remain open.

## Offline replay

Use the repository root, the authenticated node file, Linux x86-64,
Rust 1.95.0, GNU binutils, Python 3.12, pyelftools 0.33, Capstone 5.0.7
and cached crates.io packages for the locks used by [build.sh](build.sh).
The scratch Cargo manifest drops unused RocksDB, allocator and base64
dependencies from the existing table-delete probe. The script verifies
the resulting lock and three archive hashes. It uses one Cargo job.
[compile.sh](compile.sh) builds both callers and the unhinted control.
Upstream license notices are in [NOTICES](NOTICES).

```bash
set -e
w=research/work-items
p=$w/RE-009-i3910-journal-reference
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
mkdir -p work
tmp=$(mktemp -d "$PWD/work/journal-reference.XXXXXXXX")
nice -n 15 bash "$p/build.sh" "$tmp/build"
python3 -B "$p/check.py" --objects "$tmp/build"
```

The first check recomputes FDEs, destinations and referent hashes against
the ELF using the supplied records. The `--objects` step also recomputes
the candidate searches and compares all unplaced bodies, classifications
and the negative build to the captured evidence. To export fresh records
use `--objects "$tmp/build" --emit "$tmp/records"` with a new output
directory. The placement cross-check additionally needs the earlier
journal-placement packet.

```bash
previous=$w/RE-009-i3910-journal-placement
python3 -B "$previous/replay.py"
python3 -B "$p/link.py" "$previous"
```

[First build](first.log) and [clean replay](offline.log) retain compiler,
test, comparison and control output. Checkout paths and trailing spaces
are removed from the logs. The second log includes the earlier placement
replay and the two linked hashes.

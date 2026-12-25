# RE-002 #11390 • Panic hook writer selection and nested dispatch

Foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9572c05fd2054657499463efa71e17d674236205. All addresses are ELF VAs.

## Evidence

Change types: non-ui

Test results: Replayed twice on Linux x86-64 with Python 3.12.3,
pyelftools 0.33, GNU ar 2.42 and rustc 1.95.0 (59807616e).
Uses the published MIT OR Apache-2.0 libstd object from adapter-sinks
and the existing sysroot-thin and json-allocator-cleanups linked builds.
No rebuild, captured execution or shared registry edits.

    p=research/work-items/RE-002-node115-i11390-a/panic-writer-tables
    python3 -B "$p/compare.py" | cmp - "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log includes hook and closure bytes, both table
images with decimal RELATIVE triples, SLOT object section numbers,
unplaced and target BODY pairs, RAW leaves, FIELD values, exception
metadata and both OBJECT NEGATIVE pairs.

Proof of change: Sections 2657 and 2710 have identical 148-byte object
code. Their caller and callee tables resolve the ambiguity in both
directions. The following checks extend the earlier linked std-writers
comparisons with evidence for dispatch and receiver type.

| Hook load | io::Write table | Layout size/align | Slot +72 | fmt::Write adapter |
|---|---|---|---|---|
| 0x5c9b0d2 | 0x64c3888 | 0/1 | 0x5cad560 | Unix Stderr 0x64c2ec0 |
| 0x5c9b121 | 0x64c38d8 | 24/8 | 0x5caca20 | Vec 0x64c2e30 |

## Implementation and comparison

Object section 1331 pairs table references with two calls to section
483. In the target, calls at 0x5c9b0e1 and 0x5c9b12c pass the table
in RDX to 0x5c8116c. The closure preserves it in R15. Loads at
0x5c81200 and 0x5c81237 feed calls through RAX at 0x5c81227 and
0x5c8125e. A third call uses [R15+72] directly at 0x5c81289.
This supports default_hook attribution by edges. The hook and closure
have different code from the object and are excluded from match totals.

Each write_fmt selects its inner table at field +36 and calls
core::fmt::write through the GOT at +46. An error with no stored I/O
error reaches panic_fmt. A stored error on the failure branch returns
in RAX. Success drops any stored error and clears EAX. Cleanup checks
the same slot before resuming unwind. The context surrounding the
formatting diagnostic resolves repeated strings. The adjacent table
pair selects the intervening io/mod.rs location. Section 3170 anchors
the three preceding vectored-write diagnostics. Wrong table, adjacent
destination and sampled bit changes fail. No masks, S-4-P placement.

## Results and limitations

Thirteen FDE-bounded methods give 1495/1650 raw and 1650/1650 placed
bytes across 47 fields. Controller should check 464 FDE and 64 LSDA
bytes for overlap. Review attribution of node115-w4-thinlto-rust-alloc-5cad560
as std Unix Stderr. No duplicate text credit requested.

Vec write_vectored fails the plain object comparison but matches all
393 bytes of the same symbol in sysroot-thin. The 24-byte Vec drop
object fails against the 21-byte body at 0x5c73ac0. A linked JSON
deserializer cleanup matches those bytes, establishing shared code
shape only. Unique destructor origin, runtime imports, full hook
identity and all gates remain open. Next trace the closure's two
calls to 0x5c80370 and test the Cursor table reference in section 449.

# RE-009 #3910 exact checkpoint scan error constructors

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 6cb4d3d0d9e54f431da4d290a9194d5619cd61f4.
Dependency attribution is anyhow 1.0.86 (MIT OR Apache-2.0) and Rust
drop glue. All target addresses are ELF VAs.

## Evidence

Change types: non-ui

Proof of change: ../inline-scan-pairs compared target shapes. This replay
compares complete compiler FUNCs to target FDEs along both actual selector
paths. The three direct calls in each of 0x25d3f20 and 0x59ffa30 reach
Error::msg. The compiled edge at field 66 reaches construct. Its first
relocation points at a six-entry table and field 149 identifies the
MessageError<String> cleanup compared in ../diagnostic-drop. The 80-byte
allocation combines the table pointer, 48 bytes from RSI and 24 bytes
from RDI. The object_ref and downcast bodies return the field at +56
on success. Both downcasts reference the same 16 bytes at 0x454c30,
equal to the compiled constant.

Runtime logs: [offline.log](offline.log) includes full source and target
hex, hashes, symbols, actual RELA records, selector calls, GOT destinations,
controls and a final JSON array of per-FDE results. The build uses the
parent's unchanged Rust logic, adjusting relative paths in ignored work/.
The historical locked build failed because node115-db now also uses local
snap and twox-hash. The replay lock reflects those existing path dependencies.
The initial empty registry cache required a crates.io fetch. Preserve the
parent's original lock and evidence. Both replay builds use separate target
directories, release ThinLTO, overflow checks and saved objects. Neither
the probe nor any captured executable runs.

Test results: From root with the locked packages cached and rustc 1.95.0
(versions in log), run

    set -o pipefail
    q=research/work-items/RE-009-node115-checkpoint-scan-errors/diagnostic-construct
    bash "$q/replay.sh" | diff -u "$q/offline.log" -
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Two builds agree on all nine source functions, relocations and type ID.
Of 18 target FDEs, two no_backtrace bodies match raw, ten match only
outside recorded four-byte PC32, PLT32 or GOTPCREL fields. Six fail
extent comparison. No padding or truncation. Twelve opcode mutations
fail byte comparison and twenty redirects survive normalization but fail
destination checks. The two msg and construct pairs each check all
destinations against the traced target graph. This does not predict link
placement. Nested trait tables behind object_ref and object_boxed remain
open, as do full component gates.

## Controller handoff

At the working revision, three matches were already registered at
0x2a01bb0, 0x4ecdee0 and 0x4ece230. Review nine additional normalized
dependency candidates, grouped by function.

| Role | Target starts |
| --- | --- |
| msg | 0x2a02000 |
| construct | 0x2a020b0, 0x4ece2a0 |
| object_ref | 0x2a017f0, 0x4ecdc50 |
| object_boxed | 0x2a01bf0, 0x4ecdf40 |
| object_downcast | 0x2a01d30, 0x4ece020 |

No shared registry edits. The next question is why the cleanup, object_drop
and object_drop_front all grow by 75 bytes on one path and six on the other.

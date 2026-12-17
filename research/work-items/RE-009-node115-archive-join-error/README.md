# RE-009 · Joining an archive worker that did not return

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` plus local storage work.

## Target and interpretation

The range poll at 0x2a0b07b and point poll at 0x2a19436 call
0x29b0880..0x29b0963 with a label reference and a stack address.
Two further calls at 0x2a22ba5 and 0x2a2a73e share this function.
Its storage attribution follows the first two call sites. It has no
independent shard or height lookup. The callers choose the operation
name and handle the returned error.

The six bytes at 0x4304a5 put a colon and space between two Display
arguments. The label goes to 0x24a7c50. The second argument reaches
Tokio JoinError formatting through 0x64e1880. The formatter at 0x5ce1860
uses a null payload for cancellation and compares two 16-byte type
identifiers to select the panic-with-message path. Other payloads omit
the message. The adapter passes the format arguments to 0x2a02770.
At 0x29b08bf it retrieves the payload for disposal. A null pointer
skips disposal, and a nonzero size gates the allocator call. Cleanup
after failure of the formatter calls 0x29e25b0 at 0x29b0950.

The [full archive build](../RE-009-node115-archive-joins/records.json)
inlined formatting, yielding 246 bytes. That gap remains in that build.
This [separate reconstruction](probe.rs) uses a non-inlined diagnostic
helper matching the 58-byte literal and formatted paths. With the default
cold inlining setting the small driver produced 196 bytes because part of
cleanup was outlined. A cold-callsite threshold of 100 and eight codegen
units reproduce the target layout. These are reproduction parameters.
The original compiler settings and source-level helper boundaries remain
unknown.

## Evidence

Change types: non-ui

Test results: Run `bash research/work-items/RE-009-node115-archive-join-error/check.sh`
from the repository root with Rust 1.95.0 and the locked dependencies
cached. Two local targets produced the same ELF hash. A single occupied
blocking thread keeps the second task queued for cancellation. Two further
tasks panic with borrowed and owned text. A fourth panics with an opaque
payload whose destructor increments a shared count exactly once.

Proof of change: [Verifier](verify_error.py), [records](records.json)
and [object bytes](rebuilt.hex). The 227-byte FDE has 190 raw equal
positions and all 187 non-relocation bytes agree. Only the ten four-byte
ELF PC32, PLT32 and GOTPCREL fields with addend −4 are masked. Source
symbols, target addresses, printable bytes, type identifiers, linked
slots and the unwind import are checked separately. The two live copies
of the relevant 135-byte cleanup have identical object code and edges.
All 716 one-bit mutations across the five complete functions were
rejected. Only the 227-byte adapter is added. The other four functions
were already counted. This does not establish the spawn or poll bodies,
all exceptional paths, task scheduling on the node or component identity.

Runtime logs: [Independent Rust workers and comparison results](validation.txt).
No captured node execution.

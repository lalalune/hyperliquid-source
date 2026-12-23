# RE-009 #3910 · Archive reader error dispatch on #115

Linux x86-64, ELF virtual addresses, static only. Tested checkout
`f9da05f51bbdb6ffc24375b003743eac78660f8a`, node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Scope and question

Can the live reader predict the formatter's masked data and calls including
the adapter used in the EVM RPC message writer? The [earlier formatter](../RE-009-node115-db-cgu-logic-byte-matches/README.md)
and [corrected tag order](../RE-009-node115-archive-joins/README.md) are
preserved. The [receipt trace](../RE-011-i3922-receipt-block-read/README.md)
already observed this path. Here the ELF relocations are predicted independently
of the compared instruction operands.

At this revision the storage identity gate remains false (3/4). PROGRESS
counts 125 first-party windows (94,988 bytes, 39 raw equal). Including
dependency rows the catalogue has 570 storage windows, 150 raw equal,
12,253 raw differing bytes before separate placement studies. The
[mapped inventory](../RE-009-node115-storage-mapped-inventory/README.md)
intersects the full catalogue on 156 of 176 exact ranges. The 20 others
(19,676 bytes including all 16 assigned leads) include tentative owners.
This cross-check uses start and end equality across components. Neither
set establishes a denominator. Outbound ownership, native lifecycle,
uncompared bodies, unwind and complete link layout remain open. The
[previous whole packet](../RE-009-node115-whole-storage-proof/README.md)
covers a separate batch key path.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64. make doctor passed. make verify passed imported file checks then failed before edits on the unrelated packet digest for src/node115-agent-erase-state/nonce.rs. Isolated commands below.
- Proof of change: [verify.py](verify.py) builds the enum and Display impl extracted from [live Rust](../../../src/node115-db/archive-block/async_reader.rs) using vendored anyhow 1.0.86 and compiles [bridge.rs](bridge.rs) separately. Both use rustc +1.95.0 -O -C overflow-checks=yes. No captured execution.
- Runtime logs: [offline.log](offline.log) records object hex, actual RELA entries, predicted little-endian fields, decoded edges, helper observations and corrupt controls.

From repository root run

```sh
p=research/work-items/RE-009-node115-close23-storage-proof
python3 "$p/verify.py" > work/close23-storage.log
diff -u "$p/offline.log" work/close23-storage.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Placement and observations

| Complete target FDE | Object raw | After independent predictions | Fields resolved |
|---|---:|---:|---:|
| 0x16940b0 ReaderError Display | 243/297 | 287/297 | 11/16 |
| 0x1725fe0 borrowed adapter | 5/9 | 9/9 | 1/1 |

Each prediction compares S + A − P directly to the field. No code bytes
are rewritten. For GOTPCREL, S is the unique .got slot with a RELATIVE
addend equal to the registered core fmt write body or the reader entry.
For PC32, each complete length-coded format including terminator occurs
once in .rodata. The compiler's five table relocations give arm offsets
by subtracting each field offset from its addend. Only one aligned base
in .rodata satisfies all five signed equations. The verifier parses actual
.eh_frame records using pyelftools 0.32, decodes the indirect switch and
five straight-line arms to separate returns, and checks the consumer at
0x174c9e7. A bit flip in the second table entry and a redirected writer
GOT mapping each fail the corresponding independent resolver.

**Coordinator candidate.** Review existing foundation row
`node115-alt-seq-tuples-w2-1725fe0` labelled DemangleStyle. The nine-byte
shape alone is generic. The separately compiled adapter's only relocation
names the exact reader Display symbol, predicting slot 0x64e2088 and
all four differing bytes. The RPC caller pairs that adapter with the
single argument template and calls core fmt write. This supports a reader
binding for this use. Avoid adding an overlapping window.

**Remaining ambiguity.** Five PC32 helper fields (+0x2a, +0x60, +0x96,
+0xcc, +0x102) retain ten differing bytes. The two u64 arms share a
helper. The join helper's target registration describes Debug while the
live impl requests Display. The projected String arms share one object
symbol but target different 23-byte adapters. Both have equal first 19
bytes and tail-jump through the same slot to Formatter::pad. Their
behavior here cannot distinguish their placements or recover upstream
payload types. Observed helper destinations are excluded from predictions.
No claim of full behavior, exception equivalence or whole-module identity.

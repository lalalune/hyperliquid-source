# RE-008 #3926 | What does the mempool write on admission and block registration?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `33bd70637d125458bd55cc101825c02cffd442f5`.
Coordinates are ELF virtual addresses. Intervals exclude the end.
This is a partial result for consensus. The shared clocked writers retain
the foundation allocation of the [other reports](../RE-008-i3926-borrowed-rpc-reports/).
No component gate change.

## Evidence

The [line census](../RE-008-line-framer-census-115/evidence.json) locates
the writers. [events.py](events.py) checks six paths from their callers,
including two outcomes that share a writer. Each path goes from a clock
call through a literal load, the call via slot 0x64e0f80 and the record
argument in RDX. [records.json](records.json) gives instruction counts,
path digests, stack offsets and exact label locations.

| Caller | Clock | Call | Writer | Fields following the timestamp |
| --- | --- | --- | --- | --- |
| 0x2e1a120 | 0x2e1a4cd | 0x2e1a6a0 | 0x25f1340 | `add_tx`, 32 bytes, 20 bytes, `ok` |
| 0x2e098e0 | 0x2e0cedf | 0x2e0d0a8 | 0x25f2b70 | `add_rpc_tx`, two 32-byte fields, `added` |
| 0x2e098e0 | 0x2e0d3b8 | 0x2e0d5a4 | 0x25f2b70 | same, ending in `known` |
| 0x2e1da10 | 0x2e1ed82 | 0x2e1f297 | 0x25ef860 | `evicting displaced block`, 32 bytes, display string |
| 0x2e1da10 | 0x2e1dcca | 0x2e1de92 | 0x25f69f0 | `register_block`, 32 bytes, borrowed outcome |
| 0x2e1da10 | 0x2e1e636 | 0x2e1e7d9 | 0x25f2530 | `store_block unknown tx hashes`, list of keys |

The 12-byte timestamp precedes an inner tuple at +16. Local admission
copies the last four address bytes from the input saved at 0x2e1a131.
Its status starts at +88 in the outer record. Both RPC paths copy a
full second key and put their status at +96. Slot 0x64e4d08 receives
66 or 42 bytes of scratch space, a source length of 32 or 20 and a
zero trimming flag. These widths and positions are observations. The
argument names in [reports.rs](reports.rs) are hypotheses.

At 0x2e1ed53 the display call through 0x64e8768 resolves to 0x57e8870.
The displacement path copies the old 32 bytes to result +2 and writes
the presence flag at +1. The registration writer reaches 0x2e21840 at
+0x1ea. This encoder reads the tag at zero, tests the flag for
`Registered` and passes the key to 0x26310e0. The two error cases use
payload +8. The transparent `Conflict` wrapper keeps two Rust types
for those paths while sharing the error serializer.

## Implementation and comparison

[build.py](build.py) uses the [MIT tuple probe](../RE-012-node115-tuple-line-writers/probe/)
and lock, the query formatter, the [error declarations](../RE-001-node115-consensus-error-fields/diag.rs)
and the existing licensed impl-serde adapter. It changes disposable copies
of serde_core 1.0.229 and serde_json 1.0.154. [trait.rs](trait.rs)
supplies ordinary tuple fallbacks. [tagged.rs](tagged.rs) borrows the
writer across the label and separator and propagates formatter errors.

The Linux build uses Rust 1.95.0 (LLVM 22.1.2), optimization level 3,
checked overflow, PIE, line tables, eight node codegen units and ThinLTO.
A pilot with inline threshold 510 supplies the five distinct
`begin_tagged` calls into `records::put`. Only those decisions are replayed
in the normal link. The test harness and a separate retained program
derive their own choices and must agree on every saved section and
record. Neither reads the reference executable to choose calls. The
default and blanket threshold controls both miss all four matched
clocked writer sizes. [offline.log](offline.log) gives the control
lengths, section hashes, producer calls and test outputs.

[verify_events.py](verify_events.py) checks the referenced STT_FUNC
occupies its whole section, follows each root call in the linked program
and verifies the #115 unwind extent. It checks operand kinds, addends,
symbol roles, GOT slots, escape data, timestamp formatting table and
linked bytes. Each qualified body uses only its four-byte PC-relative
relocation fields with addend −4. Placing them at the resolved destinations
reproduces every target byte. CIE, CFA and exception data are checked
separately. There are 20 distinct matched addresses across 22 link checks
plus the 398-byte `to_hex_raw` check. The helper comparisons add no
registrations.

| Function | Target bytes | Raw equal | Fixed equal / fixed | Relocations | Exception sites |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x25f1340 | 1,635 | 1,509 | 1,507 / 1,507 | 32 | 6 |
| 0x25f2b70 | 1,647 | 1,521 | 1,519 / 1,519 | 32 | 6 |
| 0x25ef860 | 1,363 | 1,257 | 1,255 / 1,255 | 27 | 6 |
| 0x25f69f0 | 1,249 | 1,153 | 1,149 / 1,149 | 25 | 6 |
| 0x2e21840 | 980 | 904 | 904 / 904 | 19 | 0 |
| **Total** | **6,874** | **6,344** | **6,334 / 6,334** | **135** | **24** |

Of seven selected functions, zero are wholly raw-equal, five agree
after placement and two have unequal extents. [bodies.bin](bodies.bin)
contains the five full compiler sections in table order. The
[registry](../../byte-windows/consensus-mempool-event-reports.json)
keeps both failures separate, without aligned-byte credit or a shared
relocation mask. [unequal.bin](unequal.bin) contains their full sections
in the following order.

* The missing-key list at 0x25f2530 has 1,636 source bytes against
  1,598. Both decodes have 379 instructions in the same mnemonic
  order. The verifier checks 30 external operands and seven exception
  ranges by instruction position. It records 59 R12/R15 differences,
  a 13-byte versus three-byte NOP and one branch difference. For zero
  keys, instruction 87 jumps to 123 in the build and 125 in #115.
  The target skips two reloads. The block producer bypasses this
  report for an empty list.
* The consensus error encoder at 0x25fbb90 has 10,330 source bytes
  against 10,646. [error_arms.py](error_arms.py) resolves every signed
  table displacement from 0x5f0c44 and the corresponding object
  relocations through the link. All 46 tags reach distinct arms in
  the same order with the same names and lengths. Tag 37 shares a
  length load. Payloads beyond the exercised cases remain open.

## Offline behavior

[runtime_events.py](runtime_events.py) compiles the existing
[consensus library](../../../src/node115-consensus/) and adds an
[observer](observe.rs) to a temporary copy of the
[multistep test](../../../src/node115-consensus/tests/multistep_trace.rs).
The original assertions still run. The observer borrows the results
and writes [observed.tsv](observed.tsv). The independent reader uses the
[trace](../RE-008-node115-consensus-multistep-trace/trace.tsv) inputs,
effects and batch membership to check event order, registration result,
displaced key and missing transactions.

All 321 steps passed. The 60 projected rows comprise seven local
admissions, 47 registrations, two evictions and four missing lists.
The 47 outcomes include 38 successful registrations, two duplicates,
two stale blocks and five conflicts. The fixture uses the decoded
broadcaster for the 20-byte example. Its identity in the target is
unresolved. The clock is frozen at `2026-12-16T00:12:57`. Conflict
and eviction strings use full synthetic hex text. The exact display
format and the origin of the second RPC key remain open.

[check.rs](check.rs) also runs 1,536 cases across all byte values,
both RPC tokens, control characters, Unicode and optional keys, plus
11 lists from zero to 1,024 entries. The stock and typed builds emit
the same 385,049 bytes over 1,607 rows. Compact and pretty output
agree with ordinary tuples for the escaping cases. All 787 compact
output limits preserve the correct prefix and status. The
[Python tests](../../../tests/test_mempool_event_reports_115.py)
change every aligned object byte, operand property and tag length.
They also corrupt the event order, address, replacement, list order,
branch target and unwind coverage.

## Reproduce

From the repository root on Linux x86-64 with pinned LFS inputs,
the locked Cargo cache, Rust 1.95.0, Python 3.12.3, Capstone 5.0.7
and pyelftools 0.33, run the commands below. Builds and fixture logs
use temporary directories below `work/`. Only local Rust reconstructions
run. The captured ELF is read as data. No peer, live node, signing
operation or chain action is needed.

```sh
p=research/work-items/RE-008-i3926-mempool-event-reports
export CARGO_NET_OFFLINE=true GIT_CONFIG_GLOBAL=/dev/null
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml --test multistep_trace
python3 -B -u "$p/build.py" --repeat --controls
python3 -B tools/run_tests.py tests --only test_mempool_event_reports_115.py
python3 -B tools/byte_window_overlaps.py
make catalogue-check
```

The build verifies the checked-in evidence by default. Add `--write`
only to regenerate the binary sections and JSON. [inputs.sha256](inputs.sha256)
records the selected source and tool inputs. The two voting sources
follow the [displacement fix](../RE-008-node115-consensus-multistep-trace/displacement.md).
Repeating the build with those changes preserved the observer output,
both section files and the comparison JSON.
Both builds report the existing chrono configuration warning.

Admission decisions, block storage, two external callee extents
(301/354 bytes at 0x14c3950 and 328/346 at 0x1533e80) and full
executable layout remain outside this comparison. Can the empty-list
path preserve the live output length and enter the common closing
bracket at instruction 125 without a second reserve site?

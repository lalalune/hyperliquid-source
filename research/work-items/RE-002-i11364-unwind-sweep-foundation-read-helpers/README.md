# RE-001 #3906 and RE-002 #11364 · Monitor read helpers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial revision ba173bed89f, integrated at 657edfa1e08. Addresses
are ELF virtual addresses before ASLR. All inputs are repository sources
at the initial revision. This extends the [two monitor reads](../RE-002-i11364-unwind-sweep-foundation-client-age/)
by checking their three helper destinations and following the shared
retry, command-result and temporary-file cleanup paths. Can the helper
bodies and their complete unwind records be reproduced independently of
the earlier stand-ins?

## Observations

[Placements](placements.json) record decoded instruction bytes at the
calls and mode stores, plus every relocation destination. [Compiler
records](records.json) include the unplaced bodies, field offsets, ELF
types, symbols, addends, original frame sizes and all six unwind fields.
The earlier packets below supply the independent body digests and
destination assignments.

| Address | Earlier source and function | Bytes | Fields |
| --- | --- | ---: | ---: |
| 0x1501f40 | [Directory listing](../RE-009-node115-file-utils/) | 432 | 9 |
| 0x1502b80 | [Remove file if present](../RE-009-node115-file-utils/) | 530 | 27 |
| 0x1505b70 | [File modification age](../RE-001-node115-foundation-file-age/) | 360 | 14 |
| 0x1535d50 | [Wait with temporary file](../RE-001-node115-foundation-curl-wait/) | 256 | 12 |
| 0x1535e50 | [Output with retries](../RE-001-node115-foundation-curl-output/) | 192 | 10 |
| 0x1535f10 | [Single attempt](../RE-001-node115-foundation-curl-output-once/) | 191 | 8 |
| 0x1536720 | [Read command result](../RE-012-node115-startup-output-1536720/) | 737 | 28 |
| 0x1561970 | [Retry waiting](../RE-001-node115-foundation-sleep-retry/) | 562 | 19 |
| 0x1561bb0 | [Retry reading](../RE-001-node115-foundation-curl-output/) | 850 | 23 |

* At 0x1567c4b the directory path calls through 0x64e09c8 to 0x1501f40.
  The age routine loads R13 through 0x64e0a50 at 0x1567c93. There is
  no other decoded write to R13 until the epilogue. The calls at
  0x1567e68 and 0x1568064 use R13. Calls at 0x1567ebc and 0x1567eda
  use the same slot directly. Its relocation targets 0x1505b70.
* The active-index read calls through 0x64e0ed0 at 0x15882a6 to
  0x1535e50. The direct calls at 0x1535d8f and 0x1535e6c distinguish
  the wait and value-returning retry instantiations. Both compiled
  call relocations name their respective compiled callee.
* The calls at 0x1501ff6, 0x1535f39, 0x1561c3f and 0x1561da2 all
  use slot 0x64e0960, which resolves to 0x1536720. The stores at
  0x1501fd1, 0x1535f31, 0x1561c35 and 0x1561d95 write byte 2
  at stack offsets 0xb8, 0x18, 0x40 and 0x40 respectively. The two
  retry calls are the first and subsequent attempts in the same body.
* Cleanup at 0x1535dc7, 0x1535e9c and 0x1535f5c calls 0x1502b80
  through 0x64e0a28. This links all three handoffs to one cleanup
  destination. It does not establish that every execution reaches it.

## Reproduction and controls

[build.sh](build.sh) stages the existing Rust sources in an ignored
directory. Rust 1.95.0, Linux x86-64, release ThinLTO, overflow checks
enabled, locked offline dependencies. The file utilities use the
existing 256-unit profile. Modification age uses one unit. The command
probe uses three root units. One four-unit build places the wait and
output wrappers in the backend crate and the single-attempt wrapper
in the driver. It emits all three wrappers and both retry functions.
No probe or captured binary runs.

The two-unit isolated output wrapper, the four-unit backend containing
all three wrappers and the 16-unit command probe respectively reproduce
the output, wait and command-result code while adding four zero bytes
to each corresponding CFI sequence. The replay rejects these padded
records for the exact ledger. The original build partition is unknown.

[replay.py](replay.py) checks raw object hashes and relocation tuples
before placement. For types 2, 4 and 9 the replay uses the assigned
symbol, branch or GOT address plus the ELF addend minus the field VA.
Four addends of 20 select byte 24 of the argument state or retry table.
All others are -4. Capstone 5.0.7 decodes x86-64 in detail mode from
the FDE starts. Each RIP displacement is read as a signed four-byte
field and checked against the decoded value. The final code comparison
masks no bytes. The unwind comparison uses the repository's range,
CFI, CIE, personality, LSDA and type-entry comparisons including CFI padding.

Only the nine [exact rows](results.tsv) are new. No new code windows
or milestone changes. These are separate compiler builds. Target slot
equality and a separately reproduced helper do not prove whole-program
linkage, original source names, unexamined library implementations or
the full dependency graph. The client dispatch loop remains open.
Next compare the producer of the command passed to the shared reader
and the line-count caller at 0x1500e50.

## Evidence

Change types: non-ui

Test results: [Offline log](offline.log) records the revisions, commands,
compiler and decoder versions, two clean builds, focused tests and the
repository verification failure.

Proof of change: The previous code witnesses left nine registry starts
unassessed. Rebuilding and placing 150 fields reproduces 4,110 bytes
and nine complete frames. [Negative controls](../../../tests/test_foundation_read_helper_frames_115.py)
change slots, mode bytes, R13 dispatch, retry specialization, addends,
padding, and ledger membership.

Runtime logs: [Offline compilation and static comparison](offline.log).

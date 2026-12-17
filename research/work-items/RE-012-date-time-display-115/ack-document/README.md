# RE-001 #3906 Foundation • complete JSON acknowledgement documents

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 86d2e3f72e3edfbfaf2491c08ce9dc6130c27875. Independent MIT Rust in
src/node115-date-time-display/src/ack_document.rs.

## Evidence

Change types: non-ui

Proof of change: ack-batch intentionally leaves delimiters. The loader
previously mapped by RE-015-alert-tracker-init-115 needs a strict second
boundary. [offline.log](offline.log) retains full FDEs, bytes, toolchain
and mutated displacement checks. Text file offsets are VA minus 4096.
At 0x1503865..81 the loader duplicates pointer and length around two
zero words. 0x150388b calls 0x1574d70, which copies 48 bytes, initializes
scratch and 0x8000, then calls the established batch reader at 0x1574dc5.
The negation overflow case returns the original error. Success checks
the cursor against length and loops over exactly bits 9,10,13,32 of
0x100002600. A rejected byte enters 0x1574e7f with code 22 and calls
peek_error, whose position uses min(index+1,length). The error path
walks 40-byte records skipping zero capacities and releases the backing
store and scratch via 0x64df4a0. Landing pad 0x1574eef drops the vector.
The loader maps errors via 0x15041b0. The serde_json reader configuration
is inferred from layout. The observed word alone cannot distinguish all
feature combinations.

## Reproduce

From root with work/ available, run

```bash
set -eo pipefail
p=research/work-items/RE-012-date-time-display-115/ack-document
python3 "$p/static.py" | diff - "$p/offline.log"
python3 "$p/replay.py" | diff - "$p/test.log"
```

Runtime logs: [test.log](test.log) records two identical unmetered object
emissions and a metered local Rust run. Locked offline src/node-runtime
dependencies, vendored serde_json 1.0.154 with raw_value, unbounded_depth,
std and 64-bit arithmetic, -O, overflow checks, unwind, inline threshold
135. Chrono emits its existing bench cfg warning. No node execution.

Test results: six batch sizes times 131 suffixes, including every ASCII
byte and Unicode controls, plus seven malformed inputs. Frozen whitespace
membership, syntax positions and prefix success are checked separately
from Chrono with shared serde_json. An initial reference override omitted
the sequence length expectation. The reference now uses the same struct
name with default derive. Net allocated bytes return to baseline per case.
No panic injection. No masks or aligned credit for unequal extents.
The document body is 400 vs 424 bytes (initial question-mark version
471). peek_error and drop glue also differ here, with existing independent
matches in RE-002-json reader and wave20 allocation work. No registration
or gate. Next connect the alternate binary decoder at 0x1503943.

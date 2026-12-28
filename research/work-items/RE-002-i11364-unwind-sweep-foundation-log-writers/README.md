# RE-001 #3906 and RE-002 #11364 | Logger state and writer replacement

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Built on 06c1fb2ac946d8b0bd1ce36119ba3d8274eb4d93 plus these changes.
Replayed after integration of 46c489db659161b0e0b488729d6d8f0694e11edc.
Static target reads only.

## What happens if replacing a writer fails?

At `0x1546380` the rotating byte writer calls the rotation decision
through `0x64e0f80`. The previous writer is at offset 72. The call at
`0x1546445` builds its replacement at stack offset 48. The exception table
covers that call with a zero landing offset. If preparation unwinds, this
function has yet to overwrite the previous writer.

At `0x154644e` the call to `0x154f2a0` releases the old writer. The range
`[0x154644b,0x1546453)` lands at `0x1546532` on unwind. Both that path
and the normal return at `0x1546453` copy the same 80 bytes from stack
offset 48 into the writer. The exceptional path then resumes unwinding.
Only the normal path reaches the subsequent date and hour stores. This
separates failure during release from failure during preparation. The
[related hourly writer](../RE-001-node115-foundation-daily-liner/hourly-unwind/)
has a different entry point.

## Which callers share the configuration and stream code?

The two calls at `0x154c44e` and `0x154c462` both reach the state
payload. Only the first has a nonzero landing offset. Its normal and
exceptional continuations call the same cleanup at `0x156f3b0`. The
payload checks equality through `0x1552ab0` at three sites. The creation
path reaches `0x15a6510`, which calls the [configuration builder](../RE-002-i11364-unwind-sweep-foundation-log-config/)
at `0x15a6556`.

Accumulator construction and the node log writer at `0x5a70f30` both
call the daily opener through `0x64e0f98` and the hourly switch through
`0x64e0fa0`. The opener's output becomes the switch's input. The stack
offsets are 16 and 72 respectively. Each pair shares a cleanup range
within its caller. These call sites do not give the node log writer
Foundation ownership. Two more callers at `0x542842e` and `0x542862b`
reach the rotating byte writer via `0x64e0fa8`. Its constructor dependency
`0x14c3b30` loads the period cell via `0x64e0030`. The initial pointer
in that cell resolves to `0x14c4770`.

## Compiled comparisons

| Prior implementation or probe | Start | Bytes | Fields | FDE bytes |
| --- | --- | ---: | ---: | ---: |
| [Flush period](../RE-001-node115-foundation-stream-period/) | 0x14c4770 | 349 | 15 | 56 |
| [State payload](../RE-001-i3906-dec25-log-state-cguard/) | 0x1544b00 | 2,184 | 58 | 84 |
| [Accumulator](../RE-001-node115-foundation-accumulator/) | 0x1545d20 | 394 | 15 | 76 |
| [Hourly switch](../RE-001-node115-foundation-daily-liner/hourly/) | 0x1546000 | 883 | 28 | 84 |
| [Byte writer](../RE-001-node115-liner-inputs/) | 0x1546380 | 486 | 10 | 108 |
| [Daily opener](../RE-001-node115-foundation-daily-liner/open/) | 0x1546700 | 874 | 31 | 76 |

Every unplaced body hash agrees with its earlier record. Replay resolves
the original 157 PC-relative fields using the registered operands and
the [earlier placement analysis](../RE-001-node115-agy-foundation-relocation-fields/).
For the accumulator it starts with all 15 compiler fields, including
the 12 previously placed before that analysis. No code bytes are masked.
The six bodies already had code credit. The new comparisons establish
six exact unwind records under the repository's six-field comparison.

In the original flush-period and daily-opener probes the CFA programs
end with four extra zero bytes. The build retains these controls. It
also compiles the same functions alongside a second owned-string parser
and a caller of the opener respectively. These extra functions are
probe inputs only. The two measured bodies and their relocation positions
stay identical. Their emitted FDE sizes change from 60 to 56 and from
80 to 76 with no edits to the object files or padding normalization.

The compiler inputs are separate experiments with the existing probes'
model types and helper boundaries. The state harness permits unresolved
references at link time and is never run. This comparison leaves full
linkage, unmeasured dependencies, builder identity and review open.

## Evidence

- Change types: non-ui
- Test results: [Offline checks](offline.log) include two compiler comparisons, the period test and six packet tests. Repository verification stopped at the existing EVM RPC digest mismatch.
- Proof of change: [Corruption tests](../../../tests/test_foundation_log_writers_115.py) exercise buffer handoff, both copies, caller slots, cleanup ranges, relocation addends and trailing bytes.
- Runtime logs: [Offline output](offline.log), [compiler records](records.json), [operands and handoffs](edges.json) and [unwind verdicts](results.tsv).

Run from the repository root with cached dependencies.

```sh
packet=research/work-items/RE-002-i11364-unwind-sweep-foundation-log-writers
out=$(mktemp -d)
make doctor
make verify
make reproduce
bash "$packet/build.sh" "$out/repeat"
python3 -B "$packet/replay.py" --objects "$out/repeat"
python3 -B "$packet/replay.py"
python3 -B -m unittest -v tests/test_foundation_log_writers_115.py
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

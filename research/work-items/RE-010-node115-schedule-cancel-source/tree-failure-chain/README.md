# RE-010 #3924 scheduled cancellation failure calls and cursor lifetime

Action-dispatch, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ad73ec171610d43450fcbaed2780234c0e43a741. MIT static analysis
of the live src/action-dispatch/src/accounts/cancellation_inputs.rs
probe with Rust core (MIT OR Apache-2.0). No captured execution.

## Reproduce

Repository root, Python 3.12.3 assertions, Capstone 5.0.7, pyelftools
0.33, rustc 1.95.0 (59807616e). Four units, checked overflow, ThinLTO.

~~~bash
set -eo pipefail
d=research/work-items/RE-010-node115-schedule-cancel-source/tree-failure-chain
q=$d/../deque-drop
python3 "$d/replay.py" "$(bash "$q/build.sh")" "$(bash "$q/build.sh")" | diff -u "$d/trace.txt" -
sha256sum -c "$d/MANIFEST.sha256"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test cancellation_inputs --test market_removal
~~~

## Evidence

tree-aliases left RSI live at the second failure call. Replay it first.
At ELF VAs 0x244ba6c and 0x244ba7b both placed and target instructions
supply different RDI locations to the same slot 0x64df830 then trap
on fallthrough. The slot has RELATIVE addend 0x1680c10. Here RDI moves
to RDX, the message address 0x46e992 replaces RDI and ESI receives 43
without reading the incoming cursor. The write zero-extends to RSI.
panic forms 2*43+1 and panic_fmt pairs this with the message pointer
on the stack. The location goes at +8 in the record passed onward.
Thus neither location selection requires a second endpoint read.

## Implementation and comparison

Follow the exact undefined symbol from dying_next into main.core in
both builds. Compare complete STT_FUNC sections to actual FDE ranges.
Use signed S-4-P with S the literal for PC32 or the slot for GOTPCREL.
trace.txt keeps all input and output bytes, no masks. Both builds agree.

| ELF VA | core function | raw | placed |
|---|---|---:|---:|
| 0x1680c10 | option::unwrap_failed | 17/25 | 25/25 |
| 0x1680e60 | panicking::panic | 14/18 | 18/18 |
| 0x1680e80 | panicking::panic_fmt | 40/44 | 44/44 |

## Results and limitations

71/87 raw and 87/87 placed. Also 43/43 literal bytes. Rejected 130
individual low-bit changes and three outgoing calls redirected to
their incoming slots. Seven focused tests passed. Prior make verify
passed across the first publication. The catalogue already identifies
node115-std-1680c10, node115-std-1680e60 and node115-std-1680e80
as foundation. No new registration, gate, or production edit.
The final slot 0x64e1f30 resolves to FDE start 0x5c826c0. Its symbol
role is inferred from the object edge. No claim about that body,
runtime binding or allocator internals. Whole dying_next remains
155/938 placed. Next compare the live map drop loop's handling of
returned payloads against both inlined caller loops across iterations.
Baseline catalogue-check flagged stale research/catalogue/byte-coverage.json.

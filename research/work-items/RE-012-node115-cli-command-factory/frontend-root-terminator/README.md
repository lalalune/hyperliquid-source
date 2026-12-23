# RE-012 #3927 root terminator and hl-node action dispatch

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8985b0cc68b8bbd7fe9451b8859e2674162f0434. Independent MIT
changes in src/hl-node/src/cli.rs and tests/end_options.rs.

## Evidence

Change types: non-ui

Proof of change: With a pending chain the old parser could consume
the terminator and return Help on the following --help. Without a
pending value it blamed the marker. Both now return UnexpectedArgument
with the first trailing spelling, including an empty string or another
marker. A preceding help request still wins.

The linked VA replay repeats ../runtime-root-terminator including
its FDE checks and selector mutation. It additionally resolves the
paths skipped by 0x1631252. The command lookup hit at 0x1631287
reaches the four-byte help comparison at 0x1633327. The prefix
checks at 0x16317e3 and 0x16317f3 separate long from short dispatch.
The latter calls 0x16300c0 via slot 0x64e1c40. Long dispatch calls
0x16382c0 via slot 0x64e1c78 with help and overlapping version
comparisons and exits at 0x1634435 on the special result. With bit
34 set the branch lands at 0x1631a11 beyond both prefix checks.
The ordinary root positional miss follows the path documented in
the runtime packet. This is a static inference for the captured
root declarations and ordinary settings.

## Reproduce

From repository root with Python 3.12.3 and rustc/Cargo 1.95.0.
Use the new fixture on base and repeat with the source change.

    d=research/work-items/RE-012-node115-cli-command-factory/frontend-root-terminator
    python3 -B "$d/trace.py" | diff - "$d/target.log"
    bash "$d/test.sh" >work/hendpost 2>&1

Runtime logs: before.log and after.log retain source and lock digests,
tool versions and test output with build chatter and trailing spaces
removed. target.log retains the selected instruction bytes. The debug
harness links the actual CLI module with locked offline runtime Cargo
dependencies. No captured execution or parsed command side effects.

## Results and limitations

Test results: 60/60 front-end mismatches before and 0/60 after with
runtime agreement on all 60. All 14 isolated tests passed. Includes
EOF consistency, attached values, child scope and display controls.
The separate locked Cargo hl-node build was still compiling dependencies
at packet creation. No whole-build result, compiled comparison, masks,
helper closure, registration or gate claimed. Next trace pending root
key interruption by an unknown long option.

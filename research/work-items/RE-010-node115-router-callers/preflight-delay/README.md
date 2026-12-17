# RE-010 #3924 wrapped action delay arguments

Action-dispatch on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Baseline 3389c34ef7a70d82f39b22b1bdf61c25495a9b07. Static offline only.

## Reproduce at repository root

~~~sh
p=research/work-items/RE-010-node115-router-callers/preflight-delay
d=research/work-items/RE-010-node115-action-delay-seconds
python3 -B "$d/probes.py" | diff - "$p/probes.log"
python3 -B "$p/replay.py" | diff - "$p/static.log"
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test preflight_delay --test callers --test handler_admission --test stream_handlers --test replies
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Python 3.12.3 and Capstone 5.0.7. Replay rewrites inputs.txt from detached
memory using the sibling probes and their documented allocation hooks
and UNORD handling. The columns are wrapper depth, configuration prefix,
96-byte leaf, repeat count, detached rows or dash, result tag and binary64
hex or dash. Repetition requires verified identical rows. The synthetic
pointer and unused bytes have no address semantics in Rust.

## Observations and result

The preflight projection formerly stopped at the settings snapshot.
At 0x3bece51..0x3bece9c the callee copies 64 bytes from request +16 and
passes the action and copy to 0x36c3030. See static.log for linked ELF VA
instructions, complete delay dispatcher and containing FDE hashes.
The 0x79ae40 table and helper probes in RE-010-node115-action-delay-seconds
establish the record layouts. The new selection/preflight.rs uses the
existing leaf resolver, checked row lengths and action-wire timing code.
This separates native timing errors from detached input failures. A count
above 10000 on arm 2 selects 0x158 before reading the mode or rows.
Only success takes the optional floor at +0x38 in the settings.
The multiplier comes from separate state after the call at 0x3bece4c.

113 Rust tests passed including exact tags and all successful value bits
for 331/331 cases. Three malformed views stop before fallback. An oversized
batch with a truncated tail still uses 0.4 despite a 2-second floor.
The sibling probes also reproduced 36 isolated caller products. The
combined scaling assertions use those semantics, without claiming a
whole-preflight trace. Finite nonnegative configuration assumed. No
captured execution, codegen comparison, masks, relocation or helper
closure, registration or gate. Next connect the direct and adjusted
deadline branches to the admission and handler state.

On rebase at 03b4170fa1f1387f5b07e047870d2d49629a3a5c the new order
replies from b2b71bb25 made SuccessReply partially comparable. E0277
at callers.rs:177 prevented the focused build. StreamReply retains
PartialEq and drops the unsatisfiable Eq bound. The attached rerun
includes replies and replaces the earlier 113-test log.

# RE-012 #3927 — per-directory inputs to the mode-2 alerter

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Node-runtime. Base 0b52d531dcb552a3fa835eca1c6246be3f2675f0.
Independently authored Rust in src/node-runtime/src/firewall.rs and
src/hl-node/src/cli.rs, exercised in src/hl-node/tests/nonvalidator_startup.rs.

## Evidence

Proof of change: the enabled mode-2 visitor previously ended at two
directory names. bind_with_alerter_inputs now requests candidates,
consumes them before requesting active bytes, and passes each projected
record to a receiver before gossip root selection. before.log records the
missing API with the initial test (the final helper takes a deferred read).

ELF VA observations and raw bytes in trace.log. The name provider and
collector at 5a6a060 and 5a6a0a6 supply the vector. See
RE-001-node115-time-lock-files/PROOF.md for the candidate conversion
boundary, diagnostic preservation assumption and decimal fold. The
5a69fef addressing mode selects the final accepted slot in provider order.
5a69fe9 sends empty output to 5a6a4c9, joining the error path at
5a6a00b and then 5a6a0d0. The diagnostic path zeros stack+a0 at
5a6a17d. Successful selection wrote the same slot at 5a6a014.

The second directory request at 5a6a191 formats /active (433785).
Treat the bytes returned through 64e09d8 as opaque input. The sentinel
at 5a6a20e and parser failures via 5a6a2fc converge on a diagnostic
and zero R12 at 5a6a3e2. Otherwise the unsigned decimal accumulator
survives through 5a6a4b2. A single plus is optional. After its removal
length 17 selects checked multiplication and addition. No trimming is
visible in this loop. The two outcomes are independent. At 5a6a433
the stack word, R12, saved chain and current kind reach allocation
offsets 0/8/16/17 and RDX at the indirect call 5a6a45d. The receiver
models this transfer only. Padding and the target ABI are unclaimed.

## Reproduce

From repo root, Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0.

    p=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route
    for step in alerter-gate alerter-inputs; do
      python3 -B "$p/$step/trace.py" | diff - "$p/$step/trace.log"
    done

Replay both builds using the complete copy and Cargo commands in
../alerter-gate/README.md at this revision. Same ignored offline lock
and missing peer queue edge. No tracked lock changes.

## Results and limitations

Runtime logs: before.log, tests.log (filtered), trace.log.
Test results: 18 tests per build. Static operand-based arithmetic
cross-check on 12 frozen inputs, seven dropped record transfers detected.
The Rust fixtures include two independent read failures, valid zero
after a positive index, invalid UTF-8, wrong suffix, overflow, duplicate
and descending candidates. The arithmetic check is a static model,
not a native execution or a binary comparison. No masks, window
registration or gate requested. No live files, signing or threads in
the alerter projection. Error diagnostics and helper side effects remain
open. Next trace the receiving closure through the descriptor 64b87e0.
make verify passed before packet staging. catalogue-check reported stale shared README.md.

# RE-010 #3919 Exchange amount selection

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 90b70f73050140740ae78e2f823fa097fc50a066, owned paths identical
at reference 5df61d3a9550b97c9cd6fa16811d8ad5806d19bc. MIT.
Tested src/node115-modify-window-admission/amount.rs SHA-256
4c480a17e248ed047765816bb0b64892077e670cca9271624f8edc37de694403.

## Reproduce

Repository root, Linux x86-64. Versions in offline.log. Only the independently
built Rust probe executes. The ELF is input data for binutils and Capstone.

    p=research/work-items/RE-010-node115-modify-window-admission/transfer-amount
    cargo test --offline --locked --manifest-path src/node115-modify-window-admission/Cargo.toml -q
    bash "$p/run.sh" >work/amount-repeat
    cmp work/amount-repeat "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: transfer-legs required an external amount. The new
amount::available supplies that input to move_selected_amount for canonical
endpoints given row and lookup observations. Addresses are original ELF VAs.
Runtime logs: offline.log contains caller setup at 0x5580900, complete
[0x5588940,0x5588d84) FDE listing, relative relocations and case hashes.

R9 and the stack argument select the destination, RCX/R8 the source.
Both index state +0x1338 with stride 0x510 and count +0x1340.
At 0x558899e zero minus row +0x378 overflows exactly at signed MIN,
skipping the cap. Otherwise +0x488 must be nonnegative. Subtracting
+0x4a8 saturates on positive overflow via 0x5588c8f, reports through
0x64e4ea8 and clamps negative differences to zero. A zero limit still
visits the source. At 0x55889f6 a source token mismatch constructs
and drops a 0x17d error then returns zero. A match calls 0x447c3b0
via 0x64e7178 with row, account, 4 and byte +0x509. Only positive
signed results survive. No source selects a spot pair or zero on miss.
Unsigned underflow reports via the same 0x4524e40 referent and yields
zero. Otherwise 0x5588c0e divides the difference by 100. After shifting
by two, the reciprocal rounds up with excess 11 over 2^66 when multiplied
by 25. For every shifted input n, 11n < 2^66, so the error is below
1/25 and cannot cross the next integer. The unsigned minimum at
0x5588c26 applies only when BPL is set.

## Implementation and comparison

Test results: eight crate tests passed. Both earlier account and legs
packets replayed unchanged on base. Two release probe builds compared
equal. Rust agreed on 186624/186624 synthetic cases with a manual
branch reduction using two's complement flags and decoded reciprocal
operands. Inverting JNO changed 38304 traces. Digits denote row reads,
B and S the two balance paths, O/U overflow and underflow, T mismatch.
Includes negative ceilings, high token differences, both bounds exits,
division boundaries and signed extrema. Repeated inputs across branches
exercise independence of unused arguments.

## Limits

Row names are inferred. Stop denotes control exits. Notices project only
returning diagnostic paths. Allocation, guard calls, unwinding, default
initialization and helper internals are excluded. No target execution,
compiled identity, masks, registration or gate requested. Next recover
the two spot layouts before the subtraction.

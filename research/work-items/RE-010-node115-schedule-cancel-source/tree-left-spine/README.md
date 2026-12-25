# RE-010 #3924 scheduled cancellation terminal left descent

Base 5405c6ae505deb1b930082bbc3cfdb00dcc35fac.
Action-dispatch, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent MIT research, Rust sysroot MIT OR Apache-2.0. Static target
inspection only. Repository root, rustc 1.95.0 (59807616e), Capstone
5.0.7, pyelftools 0.33 and Python 3.12.3 with assertions. The sibling
deque-drop build retains the live src/action-dispatch/src/accounts/cancellation_inputs.rs
probe using checked overflow, four codegen units and ThinLTO.

## Reproduce

~~~bash
set -eo pipefail
d=research/work-items/RE-010-node115-schedule-cancel-source/tree-left-spine
q=$d/../deque-drop
python3 "$d/replay.py" "$(bash "$q/build.sh")" "$(bash "$q/build.sh")" | diff -u "$d/trace.txt" -
sha256sum -c "$d/MANIFEST.sha256"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test cancellation_inputs --test market_removal
~~~

## Evidence

tree-terminal left the positive-height unstarted path open. Its replay
rechecks entry and release branches including the four caller xrefs
in tree-navigation to ELF FDE [0x244b6e0,0x244ba8a). trace.txt gives
raw object and target bodies, followed by selected instructions at the
same base. Object spans [0x244b972,0x244b9b0) and [0x244b9c2,0x244ba1d)
pair with target [0x244b9ac,0x244b9d7) and [0x244b9e9,0x244ba53).
The holes belong to nonempty iteration.

## Implementation and comparison

Height H is RCX in the object and RAX in the target. Both skip descent
at zero. A nonzero remainder H & 7 drives that many loads from +2480.
Subtracting the count leaves a multiple of eight. When the initial
remainder is zero both reload H directly. Object JB at 0x244b9c9
cannot be taken with positive H divisible by eight. Target merges
the two compares at 0x244b9f7. For unsigned H below eight there are
no further loads. Otherwise each loop consumes eight links until the
counter vanishes. R15 is zero at the parent read. Object moves RAX
to RDI and duplicates the parent test. Target joins at 0x244b7b4
with the inferred leaf in R14. No assumption that deep trees occur.

## Results and limitations

Both builds agree. At object +0x2f0 and target 0x244ba10 the loop
matches 57/62 raw bytes with six consecutive identical loads (42 bytes).
Five differences select registers. No masks or relocations here.
All 34 object and 30 target non-padding last-byte mutations failed.
Seven focused tests passed. Baseline make verify authenticated inputs
then failed verify_packets on tools/gas_auction_price.py.
Whole placement remains 155/938. No registration or gate request.
Allocator, unwind and ELF identity remain open. Next compare actual
interleaving of item and node releases across internal separators.

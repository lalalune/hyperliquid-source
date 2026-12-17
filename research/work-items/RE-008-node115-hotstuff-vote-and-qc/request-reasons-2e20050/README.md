# RE-008 #3926 consensus shared request suppression

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 3858e2c33d082ba46dcc6d883129d9d7e967920a. Independent MIT Rust.

## Evidence

Change types: non-ui
Proof of change: ../vote-request-handoff/after.log covers the prior callback boundary. The new request/state.rs implements the logical map transition. request.rs connects ProposalStep and the physical vote path to one action sink. A proposal then vote for one hash records both reasons while preserving the first action and timestamp.
Test results: 93 consensus tests passed. Both optimized builds agreed with 7776/7776 static branch cases, 3258 accepted. All 28 byte mutations detected. Wrong signedness changed 648, 144 and 48 time pairs respectively.
Runtime logs: after.log (test lines) and trace.log (tool versions, raw VA records, FDE hashes, negative controls and input/output hashes). Synthetic offline execution of independent Rust only.

## Reproduce from root

    q=research/work-items/RE-008-node115-hotstuff-vote-and-qc/request-reasons-2e20050
    python3 "$q/trace.py" | diff - "$q/trace.log"
    cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
    # after.log uses grep -E '^(test |running )'

Existing Cargo.lock. The standalone harness compiles the production state module twice with rustc +1.95.0 --edition=2024 -O. Only output equality measured. For every pair of 36 raw triples, vary absent, zero-first-word and active prior time, and both pending states. The Python oracle uses decoded SETcc forms and subtraction flags, with branch order transcribed from the checked CFG. Rust also checks the post-state. These are raw comparison inputs, including values outside calendar ranges.

## Observations and interpretation

0x2e1434b loads the high bit. Proposal passes 5 at 0x2e1442d, tests the returned tag and appends tag high bit + 7 with stride 376, matching the vote layout. The helper calls 0x24240b0 with an entry descriptor. Its vacant arm initializes a word, clock, empty tree, zero previous date marker and clear byte at relative +56. The search at 0x2e20450 compares byte keys, skipping insertion on equality. Call 0x26d92b0 on miss precedes either suppression branch. We interpret those keys as reasons and the byte as pending.

A zero dword at +44 skips deadline computation. Otherwise 0x2e20689 compares the current triple against the resolved deadline with signed, unsigned, unsigned lanes. Equality continues. Either path requires +56 clear. Success stores the word, 12-byte clock and one before synchronization. See sibling vote-request-handoff for return bytes.

Physical map conversion, calendar arithmetic, asynchronous effects and clearing pending are outside this projection. No binary match, registration or gate requested. Next identify the writer of +44 and the pending clear on completion.

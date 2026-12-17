# RE-009 #3923 ABCI exceptional delay through pending extraction

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at working base a960241add0576f72bef83d7a79f49963ae306b2.

## Evidence

Change types: non-ui
Test results: Run from root with
`bash research/work-items/RE-017-node115-digest-reference-handoff/exceptional-delay/check.sh`.
21 tests per profile, Clippy, parent facts, calendar, timer and insertion
replays passed. make verify passed on base. catalogue-check reported stale
README.md on base. Shared files unchanged.
Runtime logs: offline.log has tools, FDEs, ELF VA instruction bytes, relocation,
constants, mutations and output hashes. Checkout prefix redacted and trailing
spaces trimmed. Only independent Rust executed.
Proof of change: before.log ran
`cargo test --manifest-path src/node115-digest-reference-handoff/Cargo.toml --offline --locked --test insertion`
with new tests against base Rust. Two failed because exceptional delays
returned None. Now 36300 exceptional deadline pairs match the branch
oracle plus 35616 ordinary controls. The overflow test distinguishes an
immediate primary hit preserving budget from a capped primary allowing
one secondary eviction and a subsequent keep.

## Derivation and limits

Credit RE-001-node115-foundation-cadence for the shared converter comparison.
Here 0x51521aa uses that converter for the captured delay. Negative seconds
enter 0x15ed96e directly. Unordered goes through the exponent check like
values >= 2^64. After the 1e6 multiply, 0x15ed977 via 0x64e1890 reaches
0x63efe40. Its signed bias and truncation cannot make a negative input
positive or reduce a positive exceptional finite product below 2^64.
0x15ed9a5 sends nonfinite results to conversion with zero. Negative finite
results clamp to zero. Large finite positives convert to u64::MAX us.
The reciprocal multiply at 0x15eda20 splits microseconds into seconds
and remaining nanoseconds. The timer caller caps the recombined result at
i64::MAX ns. Rust specializes these two outcomes directly in timer.rs.

The oracle scans sign and exponent classes, four significands and 65
adjacent bit patterns around multiplication overflow. Changing the scale
or saturating infinity is detected. Assumes ordinary binary64 rounding
and masked exceptions. Floating status, admission of such configurations,
native execution and linked identity remain open. No new byte window or
gate. Next connect the shared captured delay to the whole scan and replay.

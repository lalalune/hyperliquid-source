# RE-004 #3913 · Overflow in the trial benefit test

Fees, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base daf2af7dbd0ac106be236178b25c15abece762cf. Change the benefit reduction
in src/node115-fee-trial/lib.rs with its existing Cargo.lock. The parent
manifest tracks that source. The discount-lanes replay's old inclusive
mutation no longer found its operand, so its live selector and pin now
follow the new expression. Original logs and fixtures are unchanged.

## Reproduce

From repository root on Linux x86-64, glibc, default masked exceptions,
Python 3.12.3, Capstone 5.0.7 and offline.log tool versions. The C and Rust
probes read flags in fresh processes. Only independently compiled code runs.

~~~sh
p=research/work-items/RE-008-node115-fee-trial-source
d=$p/benefit-overflow
bash "$d/replay.sh" | cmp - "$d/offline.log"
bash "$p/discount-lanes/replay.sh"
sha256sum -c "$d/MANIFEST.sha256"
cargo clippy --manifest-path src/node115-fee-trial/Cargo.toml --offline --locked --all-targets -- -D warnings
~~~

## Evidence

Change types: non-ui

Runtime logs: offline.log contains the target ELF VA slice, old and new
object instructions relative to start and probe output. The replay checks
the parent FDE records and discount-lanes/static.log, including 24 corruptions,
call 2385647 via 64e50b8 to 3c18390..3c18a7e and binary64 one at 4592b0.
No helper call occurs inside 3c18754..3c18845.

Proof of change: SUBPD at 3c187bb and 3c187c3 precede MAXPD against zero,
CMPNEQPD and the packed mask. With requested one and discount DBL_MAX,
one minus discount rounds to -DBL_MAX. Multiplication by one is exact.
Subtracting this from DBL_MAX raises masked overflow. With original zero
the subtraction stays finite. The C reference isolates this difference.
The previous optimized Rust compared directly at +ace and +ae0, missing
overflow in 8/8 extreme cases. Reconstructing positive gains and reducing
all four booleans emits SUBPD at +aeb and +af7 followed by both MAXPDs,
CMPNEQPDs, SHUFPS 88 and MOVMSKPS. The compiler pairs lanes differently.
Only a nonzero aggregate matters here.

Test results: both fresh release builds produced identical start disassembly
including relocation annotations.
The printed disassembly hashes exclude relocation annotation lines because
anonymous data symbol names depend on the temporary source path. The
within-run comparison retains them. No instruction bytes are masked.
The old source is reconstructed by reversing the edit and checking its full SHA. All four isolated and four companion
cases now report overflow 8, with the preceding lane also qualifying in
three companion cases and lane three qualifying alongside lane zero in the
fourth. Four zero-base controls stay clear. All return 1a2 and store -MAX.
tests.log records 19 tests per profile, including 176 discount cases, and
six rejected mutations. No masks or new byte registrations.

## Limits

This is a compiler-specific flag observation with synthetic states. Rust
does not guarantee those flags. External admission, live MXCSR, trap behavior,
full action ABI, helper identity, ledger behavior and full component gates
remain open. Next check whether the owned minimum preserves original signaling
NaN bits when the adjusted lane is unordered.

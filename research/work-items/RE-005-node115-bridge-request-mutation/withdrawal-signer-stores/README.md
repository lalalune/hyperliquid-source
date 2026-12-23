# RE-005 #3917 bridge withdrawal signer scratch writes

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 15abf9b1ee6c42b71972ebc0a3b0886ebd0dc38c. Static observation and
independent Rust comparison for three signer outcomes.

## Reproduce

Repository root, Python, Capstone, readelf and Rust versions in trace.log.
Existing src/bridge/Cargo.lock. Only synthetic Rust tests execute.

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-signer-stores
python3 -B "$q/replay.py" | diff - "$q/trace.log"
for flag in '' --release; do
  cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml $flag --test epoch_finalization --test withdrawal_error_stores --test withdrawal_signer_stores
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui

Proof of change: The prior private helper always started from zeros.
withdrawal_signer_image in src/bridge/src/finalized_withdrawal/epoch.rs
now accepts initialized scratch and explicitly clears +8..+16 only on
missing epoch. finalize_signed keeps a zero seed. The new integration test
uses two nonzero seeds and carries both errors through withdrawal_entry and
WithdrawalLookupError::write_result. Successful keys have distinct halves.

Runtime logs: trace.log rechecks the withdrawal-entry FDEs, call slot
0x64e6478 and copy origins. Full linear decode of ELF VA
[0x36ca5b0,0x36ca93b) covers 231 instructions (907 bytes). RBX holds
RDI across calls to 0x4551810 and 0x37c5530 under the SysV ABI.
Six direct output stores split into the 0x9b pair, lone 0x2b and three
success writes. At 0x36ca916 Capstone 5.0.7's access flag failed the
write check, so the replay checks the 0f 11 MOVUPS store encoding and
memory destination explicitly. It derives the two output halves from
the loads at 0x36ca90c and 0x36ca911 using a synthetic key at rsp+80.

Test results: 672/672 bytes per profile and six changed stores detected.
Five focused tests passed per profile. Assignment preflight make verify
failed on a packet digest for src/exchange/src/perp_trade_limits.rs and
catalogue-check on byte_progress.py:390. Neither file changed here.

## Limits

Paths supplied from active-epoch-finalization. No native memory reads,
callee identity, full CFG equivalence, compiler masks, registration or
gate claimed. Inactive bytes have no assigned meaning. Next compare the
outer 0x2c02dd0 local rejection and forwarding writes with state errors.

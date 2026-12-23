# RE-005 #3917 bridge action return after state lookup

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 001624f1b3192f97b44249b2ee22a962fde27f61. Static observations and
independent Rust result reconstruction. Only synthetic Rust tests execute.

## Reproduce

From repository root with src/bridge/Cargo.lock and tools/x86_115.py.
Python and rustc versions appear in trace.log.

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-action-return
python3 -B "$q/replay.py" | diff - "$q/trace.log"
for flag in '' --release; do
  cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml $flag --test withdrawal_action_return --test fresh_finalization --test finalized_withdrawal_emulated
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui

Proof of change: Previously WithdrawalLookupError::write_result modeled
only state output. Applying that directly to action output on a request
miss leaves a5 at byte 2. The joined trace instead gives 80 xor 02 or
40 xor 02 (hex). New write_finalization_result in
src/bridge/src/finalized_withdrawal.rs separates the two buffers.

Runtime logs: trace.log records FDE bounds, RELATIVE destinations, visited
instruction bytes by ELF VA and matching images. At 0x2c02e38 the action
calls 0x44d7b10 with RDI = rsp+0x50 (interpreter stack top minus 0x290).
The empty tree sentinel at owner+0x98 and null root at +0xa0 reach
0x44d7d90 after a successful signer stub. Only the word changes there.
The jne at 0x2c02e62 takes the full copy via 0x2c02fa9. Conversely the
unsigned amount gate bypasses state at equality and u64::MAX and writes
only the word and +8 qword. The pending control stubs state itself.

Test results: Five tests per profile passed. All 11 initialized images
matched (1232/1232 bytes per profile). Five one-byte interpreter changes
altered outputs, including moving the tail copy one byte and changing
the inner miss tag. Preflight make doctor completed. Repository checks
run separately on the shared base.

## Limits

Signer images are supplied, including synthetic inactive bytes. No native
memory, full-path equivalence, compiler comparison, masks, new registration
or gate claimed. Next replace the signer stub on missing epoch.

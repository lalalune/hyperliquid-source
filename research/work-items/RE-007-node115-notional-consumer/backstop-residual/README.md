# RE-007 #3916 · Backstop allocation remainder

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Risk component, base 05fb960b026213d103076450684daa264bb4bdbc.
What receives the signed notional left after per-position truncation?

## Static observations

Original ELF VAs in target.log. At 0x4474a72 the collector descriptor
captures rsp+0x1e0. After calls to 0x3db8470 and 0x3cc5d00, a zero
remainder jumps to 0x4474bd3. Otherwise the flat path sets iterator tag
2 at 0x4474b65 and calls 0x45057d0 once. Its first 32-byte row yields
rdx = row+8 at 0x450580f. The add at 0x4474bc6 therefore updates
row+16, the difference in the [collector](../../RE-007-node115-notional-collector/README.md)
layout. The store at 0x4474bcf falls through to clear rsp+0x30.

Exhaustion returns rax=0 at 0x45059d7. Only this branch preserves the
remainder at rsp+0x30. The empty flat spans at 0x4474def reach 0x4474f90
then 0x4474fe3. A nonzero carry selects a 20-byte key from the pointer
saved at 0x4474d93, calls 0x3cce350 and 0x3f19270 and adds the carry to
the returned record at +0x48. Both adds branch on signed overflow, call
through 0x64e4ea8 and clamp using the wrapped sign if the call returns.

## Evidence

Change types: non-ui
Test results: Cargo and Rust 1.97.1 on Linux x86-64. Three focused tests passed and 79 passed across the clearinghouse suite. Four existing outcome-payload dead-code warnings.
Proof of change: before.log records the missing API on e1f94a8595da64f6a3bf0825cae0a3803d403eec with the new test. The refresh left the crate unchanged. Substituting first[1] for both first[2] accesses and wrapping_add for the fallback saturating_add failed all three tests (negative.log). Restoring the implementation passed (positive.log).
Runtime logs: Offline excerpts only. target.log retains selected instructions with bytes, omitting symbol annotations. No byte masks or captured execution.

```sh
b=artifacts/node/115/hl-node
sha256sum "$b"
readelf -rW "$b" | grep -i '^0*64e4ea8 '
for range in 4473d10:44770e5 45057d0:4505a0f; do
  objdump -d -Mintel --insn-width=16 --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b"
done
export CARGO_TARGET_DIR=work/w3-risk
cargo +stable test --locked --offline --manifest-path src/clearinghouse/Cargo.toml --test backstop_residual -- --test-threads=1
cargo +stable test --locked --offline --manifest-path src/clearinghouse/Cargo.toml
```

## Limits

Account balance is an inferred name for the supplied +0x48 word.
The Rust projection uses the existing small consumer (0–20 rows),
including its equal-key survivor. The two size-one positions at mark 2
split 5 units into 2 and 2, leaving 1 for the lowest key. Synthetic
extreme inputs check the add blocks independently of upstream reachability.
Account lookup, diagnostic effects, larger collections and later writes
remain outside this step. Trace the separate +0x38 store at 0x4475932
next. No end-to-end trade, byte identity or gate claim.

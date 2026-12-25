# RE-004 #3913 fees — consume the second solvency pass

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference base 2c805381113feb492106d1a1f7125d14f4204835.
Independent Rust in src/node115-fees/src/{tiers,solvency}.rs and
tests/traversal_return.rs. Conditional on finite inputs and normal returns.

## Evidence

Change types: non-ui

Proof of change: [target.txt](target.txt) gives indexed FDE rows and selected
raw ELF VA instructions. Both calls at 0x36a2e1c and 0x36a2eba test AL.
After the last floor check, 0x36a5c24 copies six scales from 0x79d4d0.
The six references at rsp+0xb8 point to last cross, +0x28 discount,
+0x38 keep, the original record, minimum maker and first cross respectively.
See the loads at 0x36a58dd..0x36a599a, including the empty-vector fallbacks.
Names follow the [point contract](../../RE-004-node115-fee-point-classifier/CONTRACT.v3.md).
The [bridge](../../RE-004-i3913-fees-rebuild-solvency-bridge/README.md)
passes output storage on to 0x3ddba40. The caller loads its first qword
and sets AL to one. Only equality with 2 jumps past XOR EAX,EAX.
The later CMP ECX,1 cannot select success because TEST RSI,RSI overwrites
its flags. Both the zero-size and normal cleanup returns clear AL.

The new validate_with_traversal consumes the supplied tag in that order.
The previous validate_with_solvency API continues to project floor checks
alone by assuming tag 2. Diagnostic formatting, original record identity,
allocation, cleanup effects, parallel traversal and cancellation remain
outside the projection. No binary match, normalization, registry or gate
claim. Next bind these captures to the serial quantity kernel.

Test results: [before.txt](before.txt) records the missing API on base
with the test added. [after.txt](after.txt) covers both sides, six words
including an upper-half corruption, and early rejection. Four in-memory
instruction mutations are rejected by the target replay.

Runtime logs: Offline static replay and reconstructed Rust only. Default
Cargo test profile, existing lockfile. Tool versions in target.txt.

## Reproduce

From repository root after make fde-index, with Python assertions enabled

```sh
p=research/work-items/RE-004-node115-fee-solvency-and-vlm-gates/traversal-return
python3 "$p/replay.py" | diff -u "$p/target.txt" -
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml --target-dir work/fee/build --test traversal_return
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml --target-dir work/fee/build
```

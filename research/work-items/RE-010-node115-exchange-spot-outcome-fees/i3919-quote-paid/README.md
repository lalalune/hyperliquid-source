# RE-010 #3919 · Quote paid by a classified spot participant

Exchange, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6d960a5c7bc348aabd01a7a7d7ddd5826cf268c9. The focused checks ran on
9d3d8090c07c4a2f917f0c0b1bd55335d88df662 with the same exchange sources.
The suite ran again on the refreshed base with the patch.

## Evidence

The indirect call at ELF VA 0x241a9c0 resolves via 0x64e5b58 to
0x3c0e500. See offline.log for selected raw instructions and the unwind
extent. Field identities follow the [parent packet](../README.md).

* Bid skips the debit for an absent builder at 0x3c0e734. The unsigned
  minimum in R12 at 0x3c0ea2a feeds the subtraction at 0x3c0eb61
  and both record writes at 0x3c0ebde and 0x3c0ec01.
* Ask skips zero price at 0x3c0e52e. R13 takes the requested amount
  at 0x3c0ee7a when it fits, otherwise the remainder at 0x3c0eeb8
  with zero on underflow. The debit at 0x3c0eee6 precedes the record
  copy at 0x3c0ef8c and owner cap at 0x3c0efe2. A payer who owns
  the outcome can pay one and receive it back with no net change.

SpotOutcomeFee.quote_paid projects that intermediate debit. None denotes
a skipped step and Some(0) a zero debit. The original charge still feeds
distribution. This optional field is a Rust observation, with no claim
of a native return field or persistence after event release.

## Offline reproduction from repository root

```sh
b=artifacts/node/115/hl-node
sha256sum "$b"
readelf -rW "$b" | grep 64e5b58
objdump -d -Mintel --start-address=0x241a9c0 --stop-address=0x241a9c6 "$b"
objdump -d -Mintel --start-address=0x3c0e500 --stop-address=0x3c0f56d "$b"
cargo +stable test --locked --offline --manifest-path src/exchange/Cargo.toml --target-dir work/3919-target --test spot_orders spot_outcome --quiet
cargo +stable test --locked --offline --manifest-path src/exchange/Cargo.toml --target-dir work/3919-target --test spot_orders --quiet
```

The new tests alone on the base fail with E0609. Temporarily replacing
Some(paid) with Some(requested) in spot_outcome_fees.rs fails both new
tests. Restoring the payment passes 3 focused and 38 total spot_orders
tests. The log retains diagnostics and test results without dependency
warnings. Only reconstructed Rust ran. No native execution, compiled
byte comparison, normalization or gate change. Whether downstream
observers need this intermediate value remains open.

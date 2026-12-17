# RE-010 · ValidatorSignWithdrawal through the bridge tracker

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Static ELF analysis.
This follows the [arm 41 wrapper](../RE-010-node115-staking-handlers/README.md)
past its bridge call. Rust changes cover `src/action-dispatch/src/{lib,accounts,selection,digest_vote,withdrawal_signing}.rs`,
`src/action-dispatch/tests/handler_admission.rs`, the Exchange domain helper
in `src/action-wire/src/rmp_signable.rs` and the reverse lookup in
`src/node115-staking/src/snapshot.rs`. The dispatch manifest adds the existing
bridge and global-constants crates. Cargo updates the dependent locks offline.

## Observed order

* At 0x2bdad53 the payload pointer advances by eight. The call at
  0x2c106e6 in 0x2c103b0 reaches 0x44d7210 via 0x64e6a70 with bridge
  state at exchange +0xba0, mode at +0xb9a, original caller in RCX,
  payload in R8 and history at +0x3f08. The unsigned amount at payload
  +0 must be below 0x0ccccccccccccccc. Failure returns 0x154 before
  signature recovery. The nonce at +8, signature at +0x10, user at
  +0x58 and destination at +0x6c are distinct fields.
* At 0x44d72ed a tag 5 request with addresses at +1 and +0x15 and
  words at +0x30 and +0x38 goes to 0x4526e40. The call to 0x4526230
  dispatches via the cell at 0x7d3708 + 5 * 4 to 0x45267ed. The
  `requestWithdrawal` path through 0x44e96a0 encodes five ABI tokens
  in 224 bytes. The string offset is 160, followed by the user,
  destination, amount and nonce words. The tail is the length 17
  followed by the padded string. This reuses the
  [bridge field mapping](../RE-005-node115-bridge-caller-source-fields/README.md)
  and [preimage](../RE-005-node115-bridge-preimage/README.md).
* Function 0x1778c60 distinguishes Local, Sandbox, Testnet and Mainnet
  in that order. The Bridge2 name lookup uses 0x1546aa0 and 0x154ad50.
  See also 0x154d390 and the strings at 0x466ed5 and 0x466f0d.
  Function 0x4302cd0 hashes 12 zero bytes, the 20-byte contract and
  the 32-byte ABI hash. The Agent source at 0x452704f is `a`. The
  domain chain ID is 42161 for mode 3 and 421614 otherwise.
* 0x44d734e calls 0x46e1cb0. The hash combines the Exchange domain
  (version 1, zero verifying contract, see 0x169e950) and
  `Agent(string source,bytes32 connectionId)` via 0x14ceb60 and
  0x14cef90. The two-byte prefix is at 0x7d9e60. 0x44d73c1 calls
  0x1536a90 through 0x64e0ad8. Failed recovery gives 0x7e. A mismatch
  with the original caller at 0x44d7482 gives 0x12e.
* The lookup at 0x36ca5b0 uses the history's +0x58 selector. A missing
  epoch yields 0x9b, a missing address 0x2b. Both traversals continue
  after a matching 20-byte address (row +0x40 or value +0x20), keeping
  the last key. This agrees with [snapshot membership](../staking-snapshot-members-115/README.md).
  The Rust helper now uses the greatest matching key in the ordered map.
* The outer search at bridge +0x98 (0x35be450 and 0x455a430) uses
  (user, nonce). The inner search at +0x28 (0x35be980 and 0x45541a0)
  uses (recipient, amount). Either miss yields 0x94. Thus a signature
  alone cannot create a withdrawal.
* 0x44d7765 calls 0x368acd0 on the tracker at bridge +0x80. An existing
  selection compares both fields at 0x368b1d6 and following. A conflict
  leaves the votes unchanged. A matching selection allows a late
  signature via 0x368b537. Otherwise 0x368b435, 0x368b478 and
  0x368b490 bracket an insert or replacement at 0x3cddd50 with two
  calls to 0x3686d90. The active weights path runs through 0x36c7f70,
  0x3bcb550, 0x3dd9480 and 0x4351de0. The test at 0x422e0f0 checks
  sums for overflow and compares widened products, 3 * selected >
  2 * total. Only a false-to-true crossing stores the selection at
  0x368b49d, 0x368b4b7 and 0x368b4be. The wrapper drops the returned
  clone and reports 0x1a2. The tracker retains the selection.

## Interpretation and limits

The model consumes valid, detached state. It projects the meaningful 65
bytes of each 72-byte signature slot and the effective per-key weights.
It assumes the canonical public contract entries and requires the host
to supply a local or sandbox address. The missing-contract error is an
input guard. The model omits native padding, allocation, diagnostic
payloads, registry loading, construction of weights, upstream request
creation, pruning and propagation to other services. The creation cap
branch at 0x368b341 is unreachable after the two successful lookups
under the valid-state assumption. This evidence adds no byte-window or
milestone claim.

## Reproduction

Python 3.14.10 with Capstone 5.0.7 checks 43 complete FDEs and rejects
673 instruction mutations, one altered switch cell, 19 changed slots
and nine altered data values. The independent fixture uses Nettle's
Keccak permutation and public curve arithmetic from the
[digest vote tests](../RE-010-node115-digest-votes/README.md).
It checks 12 digests and both recovery parities for each using r = s = 1.
No private key, captured process or live transaction is involved.

```sh
e=research/work-items/RE-010-node115-withdrawal-signatures
python3 -B "$e/verify.py"
python3 -B "$e/vectors.py"
for crate in action-dispatch node115-staking action-wire bridge exchange; do
  cargo test --offline --locked --manifest-path "src/$crate/Cargo.toml"
done
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --release
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

Rust 1.95.0 logs redact checkout prefixes. Dispatch passed 81 tests in
each profile and strict Clippy. Staking passed 46 tests, action-wire
60, bridge six and exchange 44. The rebuilt-node serial run passed
three tests and failed seven with unknown column family
`EvmStateStorage` on shard EvmState. At the time of the run,
`src/hl-node/src/engine.rs` used that name while concurrent
`src/node115-db/src/rocks_db.rs` exposed only `default` for the shard.
See `node.log` for the negative result. This packet leaves those
storage changes to their owning work.

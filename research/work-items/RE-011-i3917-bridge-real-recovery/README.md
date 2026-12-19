# RE-011 #3917: bridge signature recovery with the real secp256k1 code

- Component ID: `bridge` (issue #3917, "Behavior and integration": real
  secp256k1 recovery with malformed, wrong-domain and duplicate signatures)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `91b628ce83d44f7fa562634bffdda5797a19fd8e`
- Claim status: observation (call sequence, extents, error stores);
  inference (libsecp256k1 acceptance rules carried over from the public
  library); behavior test of the reconstruction (Rust)
- Scope included: the two #115 handlers that recover a bridge signer,
  `0x44d69f0` (SignValidatorSetUpdate, request tag 4) and `0x44d7210`
  (ValidatorSignWithdrawal, request tag 5), from request to the `0x7e` /
  `0x12e` decision and the tracker insert that follows.
- Scope excluded: the curve library bodies behind slots `0x64df9d8`,
  `0x64df9e0`, `0x64df9e8` (not compared here); byte identity of either
  handler; deposit votes and finalization votes, which carry no signature.
  No byte-window or progress-gate claim.

## Reproduce

```
python3 research/work-items/RE-011-i3917-bridge-real-recovery/verify.py
python3 research/work-items/RE-011-i3917-bridge-real-recovery/vectors.py
cd src/hl-node && CARGO_TARGET_DIR=../../work/target-hl \
  cargo test --offline --locked --lib withdrawal_votes
```

Python 3 with Capstone and pyelftools; Rust 1.95.0, offline, locked. Static
only: the node is not executed, no network, no private key, nothing signed.
`offline.log` holds the outputs, including the mutation runs.

## Evidence (observed in the pinned binary)

Both handlers are complete FDEs found through `.eh_frame_hdr`:
`0x44d69f0..0x44d7210` and `0x44d7210..0x44d7860`. In each, in this order:

| step | `0x44d69f0` (tag 4) | `0x44d7210` (tag 5) |
| --- | --- | --- |
| request tag store | `0x44d6cc2` `mov byte [rsp+0x10], 4` | `0x44d72db` `mov byte [rsp], 5` |
| Agent payload, slot `0x64eaae8` (RELA -> `0x4526e40`) | `0x44d6cd8` | `0x44d72ed` |
| EIP-712 digest `0x46e1cb0` | `0x44d6d2e` | `0x44d734e` |
| recovery, slot `0x64e0ad8` (RELA -> `0x1536a90`) | `0x44d6dab` | `0x44d73c1` |
| failure store `0x7e` | `0x44d6dc3` | `0x44d73d3` |
| mismatch store `0x12e` | `0x44d6e8d` | `0x44d7482` |

Each handler has exactly one call to `0x46e1cb0` and one through the recovery
slot. The validator-set handler compares the 20 recovered bytes with the
caller address with `pcmpeqb`/`pmovmskb` at `0x44d6e57..0x44d6e8b`. The
digest (`Exchange` domain, version 1, zero verifying contract, Arbitrum chain
ID, `Agent(string source,bytes32 connectionId)`) and the wrapper's rules for
`v` (0/27 -> 0, 1/28 -> 1, 2..=26 and 29..=34 rejected, from 35 on
`!v & 1`) and for little-endian `r`/`s` were established earlier in
`RE-010-node115-withdrawal-signatures` and in
`src/node115-nested-certificate-decision/src/recover.rs` (RC1..RC9). This
packet shows that the validator-set handler uses the same path.

## Implementation and comparison

`src/hl-node/src/withdrawal_votes/recovery_vectors.rs` drives
`bridge::Bridge2State::sign_withdrawal` and `sign_validator_set_update` with
`withdrawal_votes::recover`. That function is the hl-node composition of
`exchange_agent_digest`, `recover_address` and the vendored libsecp256k1
(`secp256k1-sys` 0.10.0 through `node115-consensus`). It is not an injected
closure. The expected values come from `vectors.py`, which has its own
Keccak-f[1600], Solidity ABI, EIP-712 and secp256k1 recovery arithmetic.

`vectors.tsv` has 124 rows: 2 request kinds x 2 chains (testnet `0x08cf..`
/ 421614, mainnet `0x2df1..` / 42161), 22 signatures on the correct
domain, plus 3 signatures on each of 3 wrong domains (`Exchange` with chain
1337, the other Arbitrum chain ID, and `HyperliquidSignTransaction`). That
gives 80 recovered addresses and 44 errors. Signatures are fixed public
values, such as `r = s = 1`, so no private key exists.

Cases covered, for both handlers and both chains:

* malformed: `v` in {2, 26, 29, 34} (kind 6, no curve call); `r = 0`,
  `s = 0`, `r = n`, `s = n`, `r = n + 1`, `r = 2^256 - 1`, and `r = 5`,
  which has no curve point (kind 3). Every one returns `RecoveryFailed`
  (`0x7e`), and the whole `Bridge2State` is unchanged (`assert_eq!` against
  a clone).
* accepted `v` aliases: 0/27, 1/28 and 35/36/255 recover the same keys as
  the canonical bytes.
* wrong domain: the address that the signature yields under the wrong
  domain is made the sender, and the node's digest recovers a different
  address. The result is `SignerMismatch` (`0x12e`) with both addresses
  pinned and the state unchanged. A withdrawal signature sent as a
  validator-set signature, and one validator's signature sent by another,
  also give `0x12e`.
* duplicates: resending the same signature, or an alias (`v0` for `v27`,
  `v35` for `v27`), or the high-s twin `(r, n - s, v ^ 1)`, recovers the
  same validator. It replaces the stored 65 bytes and adds no vote. The
  quorum, three equal stakes, so 9 > 6, is reached only on the third distinct
  validator, and a repeat after the quorum returns `Pending`, not a second
  `QuorumReached`.

Independent agreement: `verify.py` rebuilds all 12 rows of
`RE-010-node115-withdrawal-signatures/vectors.tsv` (ABI hash, connection
ID, domain, digest, both recovered addresses) with this packet's code. That
packet's curve and Keccak code is separate.

Mutation controls (see `offline.log`):

* `verify.py` rejects 11 mutations: the tag immediate, both error
  immediates and the recovery slot displacement in each handler, a swapped
  expected tag in each, and an altered vector.
* The Rust tests fail when `recover` hashes with chain 1337 (M1, all 3
  tests), when one vector address is altered (M2, 2 tests), when the
  withdrawal tracker keeps the first bytes of a repeated signature (M3, the
  withdrawal test), and when `r` is read big-endian (M4, all 3 tests). They
  pass again after restore.

## Results and limitations

* The issue item "test signature recovery with the real secp256k1 code"
  is covered for both bridge recovery sites. The `bridge` crate API still
  takes the recovery function as a parameter by design. The real one is
  linked in `hl-node`, and these tests run through it.
* The vendored library is `secp256k1-sys` 0.10.0. The #115 binary embeds
  0.11.0 (`RE-002-node115-small-deps-version-reconciliation`). The
  acceptance rules exercised here (overflowing scalars rejected, zero
  scalars rejected, high s accepted, x without a point rejected) are those
  of the public library recovery API in both versions. The curve bodies in
  the binary are not compared by this packet.
* High-s acceptance is an inference. `0x1536a90` makes only the parse,
  recover and serialize calls (RC1..RC9), with no normalization call, and
  libsecp256k1 recovery does not require low s.
* The validator-set member order in the signed lists (descending
  `(power, hot, cold)`) is taken from `ValidatorSetUpdate::request`. These
  vectors reproduce it but do not establish it independently.
* `SignValidatorSetUpdate` is not yet dispatched in `src/hl-node` (only
  withdrawal signatures are). This test calls the state machine directly.

Next question: wire action arm 30 (`SignValidatorSetUpdate`) through
`hl-node` with this recovery, then fold these steps into the joint
deposit -> withdrawal -> signatures -> finalization -> epoch change
sequence test that the issue asks for.

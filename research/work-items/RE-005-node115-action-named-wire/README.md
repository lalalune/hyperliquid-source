# RE-005 · Node #115 named actions through recovery

This packet binds `src/action-wire/src/user/named.rs` and the node recovery
test to Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The working tree is based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

## Which bytes does each route sign?

The [serializer arm inventory](../RE-010-action-serialize-tag-dispatch-115/arms.tsv)
names the 92 destinations and their payload forms at 0x2bce570.
[probes.py](probes.py) imports the earlier
[signing model](../RE-005-node115-action-signing/verify.py) and follows
these bodies with the map flag set and the human-readable flag clear.
The comparison observes the 32 bytes passed at the recovery boundary
0x1536a90 from 0x36c2050 and 0x36c3180. It checks a single call and
the success projection separately on each path.

[named.tsv](named.tsv) contains 244 rows with 488 digest results.

- The 20 typed variants use five distinct native records per variant
  from the signing probes. The chain selector is the case modulo four,
  and the nonce is 0x0123456789abcdef. Both routes use the typed hash.
  The Rust reader decodes all the fields, re-encodes to confirm the named
  binary form and checks the context before hashing.
- The other 72 variants use cases 0 and 3. Case 0 has neither optional
  suffix field. Case 3 supplies twenty bytes of 0x03 and expiry 123.
  These are synthetic layout probes with zero-filled payloads except
  for required fields described in the script. They are not fixtures
  for downstream account or trading eligibility.
- The first Keccak input is independently compared for all 288 of the
  latter routes. The standalone Agent path consumes the body and suffix.
  A multisig payload adds the two fixed-width hex addresses in a tuple,
  using bytes 21 through 40 followed by 41 through 60. The standalone
  MultiSig hash removes the type field and uses a three-field map.
  The nested route keeps the complete tagged map. The two cases contain
  zero and three signatures respectively, and both nest Noop.
- AgentSendAsset has the standalone nonce check described in the earlier
  signing packet. Noop, ClaimRewards and AgentEnableDexAbstraction use
  the unit serializer 0x2610750. The remaining ordinary L1 fields are
  traversed as MessagePack values. Their original bytes are preserved.

## Why is a table index insufficient for VoteGlobal?

At 0x2bcfcee the serializer passes the start of the Action itself to
0x28ebdf0. The first u64 therefore controls more than the outer tag.
The 114-entry jump table at 0x5fc954 uses word minus 20, or entry 77
on unsigned underflow. A second copy at 0x28e7450 uses 0x5fc5c4.
Both entry-77 arms pass the same pointer without an eight-byte advance.
The selected name is DD. At 0x28e3f50 its child table at 0x5fc454
selects word minus two, or entry one on underflow. The corresponding
first-party names are the Short114 and Tag18 visitor sets.

[votes.tsv](votes.tsv) checks 133 words across both signing routes,
including all 114 primary and 18 child names. Words 0, 1 and 3 each
select the r arm for these probes. The selector cannot recover the
original native word from those names. A separate check verifies
the three sets of signed relative destinations against their #115 FDEs.

Two initial synthetic failures are retained in [validation.txt](validation.txt).
The index-derived value 0x9a selects the outer arm but is outside the
114-entry inner range. Word 97 selects DD and would then index 95 into
the 18-entry table. Both attempts left the valid dispatch contract.
The Rust helper rejects them as native VoteGlobal words. It does not
attribute a native error code to malformed in-memory input.

## Evidence

Change types: non-ui

Proof of change: Callers previously supplied an already selected typed
record or chose the L1 hash manually. `NamedAction::parse` now selects
the route from the observed type name. The integration test parses the
wire bytes and checks the same three independently computed addresses
as direct recovery in the [signing packet](../RE-005-node115-action-signing/README.md).

Test results: The [offline log](validation.txt) covers the 754 digest
comparisons across the two tables, including repeated controls, and the
locked Rust tests. The Rust suite checks truncation, trailing bytes,
unknown names, a second type field, unsupported markers, invalid UTF-8,
oversized lengths, excessive nesting, nonce and chain precedence and
malformed child selectors. Reproduce from the repository root with
Python 3.14 and Rust 1.95.0.

```sh
export CARGO_NET_OFFLINE=true PYTHONDONTWRITEBYTECODE=1
d=research/work-items/RE-005-node115-action-named-wire
python3 -B "$d/probes.py"
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test action_signing
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime e2e_phase5_full_closure_runtime_integration -- --exact
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [validation.txt](validation.txt) records the synthetic model
and local Rust runs. The model supplies allocation, byte copies, a sponge
and the recovery boundary. The node test uses the sibling consensus
verification provider and a public test vector. No private keys, signing,
captured executable or network access are used.

## Limits

The Rust read API accepts a bounded subset of the observed serializer's
output. Ordinary L1 payloads receive structural checks only. Their complete
semantic schemas, arbitrary inbound MessagePack, custom extensions,
other input representations, complete native deserialization, stateful
authorization and quorum remain unverified. The nesting bound is a local
safeguard. No byte-identity or completion gate is requested.

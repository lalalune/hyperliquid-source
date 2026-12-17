# RE-011: validator-set signature rounds, finalization votes, and request hashing in node #115

- Component: `bridge`. Issues: #3929, #3917.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for the code paths, interpreted steps, and inner request hashes; names are inferred. No gate changes.

## Question

Does `Bridge2State` match node #115 across opening a validator-set signature round (`0x3688f90`), signing a validator-set update (`0x44d69f0`), voting that Ethereum finalized an epoch (`0x44d7f10`), and ABI+Keccak hashing `BridgeRequest::UpdateValidatorSet` (`0x4526230`)?

## Result

Several rules differed between the previous model and #115:

| Rule | #115 | Model before |
| --- | --- | --- |
| Voter / signature map key | 32-byte `ValidatorKey`, preserved across signer changes | 20-byte hot address |
| `open_signature_round` (`0x3688f90`) | Opens an empty round for an epoch; duplicate returns `0x9e` | Missing |
| `sign_validator_set_update` (`0x44d69f0`) | Checks active-epoch membership (`0x2b`), stake/epoch range (`0x154`), recovers signature (`0x7e`/`0x12e`), then compares against recorded epoch (`0x9b`/`0x37`); tracks `decided` flag and 2,199 open-round limit (`0x368e926`) | Compared before recovery; no `decided` mark, no `0x9b` missing-epoch error, no open-round limit |
| `vote_validator_set_finalized` (`0x44d7f10`) | Checks `0x2b`, `0x154`, `0x9b`/`0x37`, no-op if `epoch <= selected`, 2,199 open-vote limit (`0x368c025`), marks `decided`, advances history `+0x58`, and prunes `validator_set_signatures` strictly below `epoch` (`round >= epoch` kept, `0x368a570`) | Stored `current_validator_epoch` on `Bridge2State` and pruned `round <= epoch` (dropping the finalized epoch round itself) |
| `UpdateValidatorSet` member order (`0x4526230`) | Encodes `(power, hot_address, cold_address)` entries in **descending** order (`BTreeSet::iter().rev()`) | Encoded in ascending order |

[machine.rs](../../../src/bridge/src/machine.rs) and [deposit_votes.rs](../../../src/bridge/src/deposit_votes.rs) now follow #115, storing 32-byte `ValidatorKey` entries across deposit, withdrawal, and validator-set trackers. [l1_validators.rs](../../../src/hl-node/src/l1_validators.rs) passes each validator's 32-byte key from epoch history, and [bridge_ledger.rs](../../../src/hl-node/src/bridge_ledger.rs) persists the updated key and `SignatureRound`/`EpochVotes` layouts.

## Evidence

Change types: non-ui

Proof of change: [verify.py](verify.py) interprets the pinned #115 ELF bytes with `tools/x86_115.py` (the captured binary is never executed). It sends 1,336 steps across 63 scenarios through `0x3688f90`, `0x44d69f0`, and `0x44d7f10`, reading native map state back into [oracle.tsv](oracle.tsv), and runs `0x4526230` with its live ABI encoder and Keccak-256 across 6 validator sets into [requests.tsv](requests.tsv).

- Eight byte patches on #115 target code (`0x364ccd2`, `0x364cea0`, `0x44d6f17`, `0x44d6e8b`, `0x44d806e`, `0x44d807f`, `0x44d80da`, `0x422e25f`) each change the derived table (`8/8`).
- Both open-vote limits (`0x368e926` and `0x368c025`, immediate `0x897` = 2,199) are verified in #115 by patching the immediate to 3 and checking the fifth open round is dropped until a round decides or another voter opens it.
- [validator_set_votes_emulated.rs](../../../src/bridge/tests/validator_set_votes_emulated.rs) replays all 63 scenarios / 1,336 steps, all 6 `0x4526230` inner hashes, and both 2,199-round bounds offline in Rust (`0` registry deps).

Runtime logs: [offline.log](offline.log).

```sh
python3 research/work-items/RE-011-node115-bridge-validator-set-votes/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_bridge_validator_set_votes_115
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

## Limits

- `verify.py` stubs allocator/libc memory helpers, error logging, Agent digest, and ECDSA recovery for the step loop (checking all arguments passed into them), while `requests.tsv` exercises `0x4526230` end-to-end with native ABI encoding and Keccak-256.
- `Bridge2State` does not own validator history (`+0x58`), so the caller selects the new epoch upon `BridgeVoteOutcome::QuorumReached`.
- No captured binary was executed. No component or release gate is flipped by this packet alone.

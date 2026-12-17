# RE-008 #3928 · Pending jail vote expiry

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Which proposed times cause removal from the pending tracker?

## Evidence

`static.log` records selected ELF VAs and bytes from GNU objdump 2.42.
`replay.sh` verifies the digest and decodes from indexed unwind starts.
Ranges identify FDE extents only. Symbol suffixes and trailing spaces
are omitted. The parent packet identifies the action and state arguments.

* The vote arm copies 8+4 bytes at 0x3c3c2dd and passes the proposed
  deadline in R8 to 0x368fa30 with state+0x98 in RSI. The tracker selects
  +0x18, hence state+0xb0. The nested insert at 0x36900aa passes the
  proposal to 0x3ce3660, which stores it at +0x14 in a 32-byte ring row.
* 0x3c35fe0 passes the +0xb0 iterator and the supplied clock at iterator
  +0x48 to 0x3d6e9d0. For the first removal candidate, 0x4230410 reads
  the nested tracker and prepares iterators over 32-byte and 12-byte
  rows. A true result from either scan skips the target. Exhaustion
  copies its 20-byte key and returns tag 1 at 0x42306d8. A missing
  inner entry takes the same removal path.
* 0x37c2600 reads the time at ring row +0x14 or the tree value pointer.
  Signed day and unsigned seconds use setle and setbe. At 0x37c26ab
  and 0x37c2740 a fraction less than or equal continues scanning.
  A greater time returns true. 0x37c0a80 checks 12-byte rows with the
  same ordering. Subsequent targets use 0x3d3bb60, calling the same
  scans. True at 0x3d6ed0c skips key collection.
* 0x3c361a5 sends each collected key to 0x3689390. It adds +0x18 to
  the tracker and calls 0x3ce5ff0. The ring length drops at 0x3ce6306
  and the tree count at 0x3712fd3. Only then do the separate jail
  and manual history passes run.

Inference for the represented pending signer votes in
`src/node115-staking/src/{jailing,validator_lifecycle}.rs` follows directly.
Keep the entire target if any proposal exceeds now. Empty and all-elapsed
targets go. No membership test or additional grace interval occurs here.
The lifecycle test uses equal weights. A retained older vote permits the
next vote to cross strict two thirds, while an expired singleton leaves
two new voters short of quorum.

## Offline checks

Run from the repository root with the indexed #115 artifact.

```bash
q=research/work-items/RE-008-node115-staking-jailing/vote-expiry
s=src/node115-staking
make fde-index
bash "$q/replay.sh" > work/vote-static.log
cmp "$q/static.log" work/vote-static.log
export CARGO_TARGET_DIR=work/target/vote-expiry
cargo +stable test --locked --offline --quiet --manifest-path "$s/Cargo.toml" --test live_jailing vote_expiry
cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml" --test live_jailing
cargo +stable test --locked --offline --quiet --manifest-path "$s/Cargo.toml"
bash "$q/controls.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

`before.log` ran the first cargo command with only the first new test on
430038c78b99e0a2a47d71b0f6f0303d57a1c478. Membership filtering kept an
empty and an elapsed target and discarded a mixed one. `controls.log`
records both altered predicates failing the quorum test on the patch over
f0d681620f235d5d3ba3401d1d4483735a54b90a. `after.log` records the
tested revision and patch input hashes, 6 live tests and 122 crate tests
passing with stable 1.97.1. Logs omit compilation paths and retain suite
result lines.

`combined.log` also checks the concurrent manual-history change
f601fc74dcbf771e66c399e39e0f5ab24d3f12d1 in a temporary crate copy.
Apply its lifecycle and manual test hunks, retain its prune_jail_times
helper and use its call immediately after prune_jail_votes in place of
the single jailed_until retain. Run the second cargo command with
`--test manual_unjail` appended against that copy. All 10 passed.

`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_node115_staking_jailing`
gave four passes and one version error in the parent verifier
(`parent-check.log`, checkout prefix removed). Installed Capstone 4.0.2
cannot satisfy its 5.0.7 pin. The static replay uses independent GNU
disassembly. No dependency, registry or gate changes.

Static value model only. No native execution, scheduler, compiled match,
layout or helper closure claim. The second timestamp collection can also
prevent removal in the ELF. Its population and reachability for this
action remain unresolved and are the next question. The existing Rust
model stores only pending votes keyed by signer.

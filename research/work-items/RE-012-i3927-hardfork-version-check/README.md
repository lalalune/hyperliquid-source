# RE-012 #3927: the hardfork version at the start of a node

- Issue: #3927 (node-runtime)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation, re-derived from the target bytes by `verify.py`, except where marked
- Scope included: what #115 does when the version of its state is not its own, in both run modes; the same in `hl-node`
- Scope excluded: how the signed `node_metadata.json` is read and verified, and a state that comes from a peer

## Reproduce

```sh
p=research/work-items/RE-012-i3927-hardfork-version-check
python3 -B $p/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test freeze_height
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test freeze_height --features fault-injection
(cd $p && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The target is never run.

## Result

`0x595aff0` gets the version of the state (context `+0x18`) and the chain. It takes the version of the release from the
metadata file and compares the two for equality. [versions.tsv](versions.tsv) comes from interpreting its bytes with
stand-ins for its callees: a higher version of the state is refused, and so is a lower one, with

    unexpected state hardfork version: 2, expected hardfork version: 1

The [metadata gate packet](../RE-001-i11358-w21-startup-metadata-gate/README.md) has the instructions of this function. New here
is where it is used and how the process ends:

- It has two callers, the startup futures `0x2af0660` (at `0x2af07ba`) and `0x2cbbbe0` (at `0x2cbc535`). That packet
  describes the call as part of mode 2, `run-non-validator`. The arm of `run-validator` jumps to the same place
  (`0x2af353e`, `0x2cbeb8e`), and neither future can complete without the call. So both modes compare.
- `run-validator` does its wallet checks (`0x24b7920`) before the comparison.
- The step that begins the next hardfork on a frozen state
  ([RE-012-i3927-initial-height](../RE-012-i3927-initial-height/README.md)) is in the restore, before both.
- An error is a panic at `node/src/startup.rs:60:21`: `failed to validate hardfork version: ` and the text above. No frame up
  to `main` catches it, so the process ends with status 101
  ([RE-012-i3927-validator-home-checks](../RE-012-i3927-validator-home-checks/README.md)).

So a release from before a freeze loads the frozen state, begins the next hardfork in memory, and then refuses it.

The text `state hardfork version {} is newer than binary hardfork version {}` is not part of this. Its function `0x15a20a0` is
called only by the visor's time lock alerter `0x5a35f50`, for a release on the server
([RE-012-i3912-release-records](../RE-012-i3912-release-records/README.md)). `hl-node` used it for its checkpoints.

## Comparison with hl-node

`hl-node` now stores the number of freezes and the initial height with the ledgers of its checkpoint, so they are part of its state
root. It begins the next hardfork on a frozen state, and then compares, in the order and with the texts of #115.
`freeze_height` shows with real processes:

- After the freeze, this release ends with status 101 in both modes, as often as it is started. The checkpoint stays as it was.
- A build that has version 2 goes on. It reports version 2 and height 3 to a peer and in `visor_abci_state.json`, and applies
  blocks of the validators in hardfork 2 from a local peer. After that the old release refuses the state without another step.
- A build with version 3 refuses it too.

Since 2026-12-25 `hl-node` takes the version from the signed `node_metadata.json`, if the data directory has it, in both modes.
`the_signed_metadata_names_the_version_of_the_release` in `freeze_height` uses the file of #115 (version 109, signed for
Mainnet) with real processes:

- A state of version 1 is refused, with `unexpected state hardfork version: 1, expected hardfork version: 109`.
- After 108 freezes the state has version 109, and the node starts.
- With another version in the file, or on Testnet, the text is `failed to validate hardfork version: invalid signatures (a)`, the text
  of the resolver `0x50d9c50` ([RE-009-node115-abci-version-resolver](../RE-009-node115-abci-version-resolver/README.md)).

Still different:

- `hl-node` can start without `node_metadata.json`, as a local chain has no release: then the version is 1. #115 cannot. The
  file is in the data directory of `hl-node`, and in `hyperliquid_data` of #115. Only the non-default feature
  `fault-injection` reads a version from `HL_NODE_HARDFORK_VERSION`.
- An older checkpoint has no such section. It reads as version 1 and height 0, which is what it was, so it is not refused.
- #115 also resets the action delayer (`+0x40c0`) and the words `+0x3e28`, `+0x3ee0` and `+0x39b0`. `hl-node` does not store them.
- `hl-node` does not compare its hardfork with that of its peers at the start, as `0x2adce40` does.

## Limits

- `verify.py` follows branches and calls that return. It does not follow a resumed future through its jump table; it starts
  at each entry of the table instead.
- That the state word of the comparison is the one after the step is read from the order of the calls, not measured.
- No byte window is added, and no gate of `node-runtime` changes.

# RE-012 #3927: the votes that end a node, and the node that ends

- Component ID: `node-runtime` (the service `node_disabler`), `exchange` (the vote) and `node` (the program).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Questions: who fills the two sets that `node_disabler` reads, under which conditions, and does the reconstructed
  program end as #115 does?
- Claim status: the effect of the votes comes from interpreting the target bytes. The other two dispatchers and the
  readers are read from the disassembly. The end of the process was seen only on the reconstructed program.
- Scope: two choices of `VoteGlobalAction`, and one named service. No #115 process ran.

## Finding

1. **The votes.** Choices `Z((Address, bool))` and `aa((Ipv4Addr, bool))` have the indices 48 and 49 (words 68 and 69) in
   the jump tables of all three dispatchers of global votes.

   | Dispatcher | Arm of `Z` | Set | Arm of `aa` | Set |
   | --- | --- | --- | --- | --- |
   | `0x28cd7a0` | `0x28cea5c` | `+0x1098` | `0x28cebcf` | `+0x10b0` |
   | `0x538cd30` | `0x538e002` | `+0x1098` | `0x538e172` | `+0x10b0` |
   | `0x5397b50` | `0x5398e22` | `+0x1c08` | `0x5398f92` | `+0x1c20` |

   The first two take the `Exchange`, the third the abci state that has it at `+0xb70`. `true` inserts into a B-tree set
   and `false` removes. Nothing else happens: no arm has a check, and the status is always `0x1a2`, also for a member that
   is there already or is not there.
2. **The conditions.** Both are ordinary votes: more than two thirds of the stake, and one address of the list of the
   chain. The freeze height (`G`) does not need that address.
3. **The names.** `c_staking` is at `Exchange+0xd88`, so the sets are its `+0x310` and `+0x328`. Its writer names them
   `disabled_validators` (`0x2c7a2ec`) and `disabled_node_ips` (`0x2c7a310`,
   [packet](../RE-008-staking-disabled-ip/README.md)). `GlobalSettings.upper_z` is now called `disabled_validators`.
   It is not the set at `c_staking+0x1e8`, which holds retired signers.
4. **The reader.** Of the functions with one of these offsets as a displacement or addend, only `0x4faca70` uses the sets
   apart from the dispatchers and the clone `0x55ea030`. It is the check of `node_disabler`
   ([packet](../RE-012-node115-home-node-policy/README.md)). The other hits are fields of futures and of library types.
   This census is of syntax: a use through another base, like the `c_staking` writer, is not in it.

## What the node does now

- `hl-node` runs both votes. Before, they refused the block. The sets are part of its state, checkpoint and state root.
  Older checkpoints still load.
- It starts `node_disabler` before its listeners and its block thread, as #115 does (`0x2aecd56`, `0x2cb8376`). If its IP
  or the validator that its wallet signs for is in a set, it prints the panic of #115, then the warning of
  `tokio_spawn_forever`, goes on for 20 s and ends with status 1. It looks again every 10 s.
- The signer of one of the four validators that #115 exempts is not checked. `run-non-validator` has no signer.

This is a failure of a supervised service that needs no injected fault: the program reaches it from its state.

## What was checked

`verify.py` runs 532 votes through the target bytes, 28 of them through the vote entry `0x2bf00f0`, and through the Rust
code. Status, decision and both sets agree after each. It reads the six arms, repeats the census and changes a result with
each of 5 byte patches. The older [packet of global actions](../RE-010-node115-exchange-global-actions/README.md) still
gives zero differences in 14,399 transitions.

`home_node_disabled` starts six real processes: three that end, one of them on IPv6 only, and three that go on past the
second check. One of the
three has the signer in the set instead of its validator. Unit tests cover the vote, the checkpoint and a node that is
disabled while it runs.

Still different:

- #115 asks the network for its public address (`home_node_public_ip`, `0x26a1f70`). `hl-node` asks nobody. It takes the
  address of `--loopback-listen`, or else that of `--http-bind`. With only an IPv6 address it has no IP that a vote can name
  (`0.0.0.0` stands in), and the validator is still checked. #115 panics at `node.rs:962` when it has no IP.
- The tag at `+0x9d0` was traced later: `run-validator` gives the check a signer and `run-non-validator` does not
  ([RE-012-i3927-validator-home-checks](../RE-012-i3927-validator-home-checks/README.md)).
- The process tests start from a stored state. No test sends such a vote through a block, because one voter must be a
  listed address of the chain, and nobody here has its key.
- The other choices of `VoteGlobalAction` that were not handled before still refuse the block.

## Reproduce

```sh
p=research/work-items/RE-012-i3927-node-disabler-votes
python3 -B $p/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test home_node_disabled
(cd $p && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output at #19446, before the IPv6 case was added.

## Next

How the #115 process ends after the 20 s of the supervisor.

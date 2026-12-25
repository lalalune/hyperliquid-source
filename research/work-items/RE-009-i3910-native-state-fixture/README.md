# RE-009 #3910 · Complete named checkpoint with a selected EvmState receipt

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This is a synthetic interoperability test. It runs only reconstructed Rust and
a Python reference. No captured executable, private data, signatures or network.

## What the fixture establishes

The [helper](../../../src/hl-node/tests/native_state/fixture.rs) reuses the
[36,144-byte named checkpoint](../RE-009-node115-abci-named-checkpoint/populated.rmp)
already paired with `Ea` in `observe/bootstrap.rs`. Its [writer evidence](../RE-009-node115-abci-named-checkpoint/)
covers the complete 59-field Exchange with 16 Locus children and empty `aux`.
Read `exchange.locus.ctx.height = 14` and `chn = Testnet` from that same frame.
Changing only the positive fixint at byte `0x5e` advances `ctx.round` from 15
to 16. Neither height nor chain changes.

With the original and mutated frames, `read_state_file` and
`decode_named_checkpoint` succeed, and typed encoding returns the identical
bytes. The [Rust check](check.rs) creates private native RocksDB receipts using
the existing bulk loader, closes the writer, checks that the unmarked height is
missing, writes the typed completion marker and selects height 14. Height 15
still misses. The read-only visit checks every visible row before the selected
database is reopened and all three LtHashes rebuilt. No sidecar or other shard
supplies values. Without pairing, slot 31 remains missing and reduction fails.
A selected empty receipt and a selected single-row receipt each fill **59/59**
slots and **16/16** children. No synthetic compact buffers replace named reads.

| EvmState | Round | ABCI root |
| --- | ---: | --- |
| one account | 15 | `fe26488cdc6dba87cf63c7fa8cebc878cda67a7e70c91049e343595fe4989e8c` |
| one account | 16 | `19714aee5bf262b5a4e29be2b1a91ba942e3d5b15d3152928c964e3bfd356595` |
| empty | 15 | `c666bd408c07683b94810cc2a60c6deba77a9bfa88691a81fd1701601cce421d` |
| empty | 16 | `ddcaf94df4adb4b92e6c882349a97fe483139d2005da576215bef1cdfa30915d` |

## How the expectations were obtained

The first run exports only invariant slot data. It withholds the entire context
`0.0`, chain `0.5` and optional LtHash triple `31.0.0`. The export pins 1,859
unchanged leaf digests, 1,036 branches and three holes with SHA-256
`d679e473da128eb689b9864086af968831649f0fbc127d4cbed43e4bcc1c0b78`.
The first run never reduces a complete report.

[roots.py](roots.py) reconstructs the context including both clocks and the
optional transaction index, Testnet tag 2 and all three accumulators. The
account key is `Ea` followed by twenty `09` bytes. The value `80` denotes
the empty MessagePack map. The 92-byte preimage at `0x3c29090` consists of the
address, 32 zero balance bytes, eight zero nonce bytes and Keccak-256 of empty
code. With one row, adding the BLAKE3 XOF output to a zero accumulator leaves
those 2,048 bytes unchanged. Contracts and storage have zero counts and zero
arrays. See [live restore](../RE-009-node115-live-state-restore/) and
[the slot 31 visitor](../RE-009-i11359-compact-hyper-evm/).

The [Python reference](../RE-009-node115-hash-signature-tracker-root/reference.py)
supplies the compression rounds, six published BLAKE3 controls and the
[indexed MessagePack encoding](../RE-017-abci-root-tree-115/). It takes no
Rust root as input. A second Rust run checks all four fixed expectations. Python
then compares all four 135,246-byte preimages byte for byte. The account
changes only slot 31. The round change is confined to the Locus context.

**Limit.** The calculation shares invariant leaf projections with the Rust
reader. It independently tests the omitted subtrees and final reduction.
It does not independently recover all leaf readers, authenticate a signed
state, execute a production restore or establish #115 runtime equivalence.

## Replay

Use Linux x86-64 and the built `hl-node` library from the offline integration
build. [inputs.sha256](inputs.sha256) pins the relevant sources on checkout
`f38c59b0144e93ca2a9c3a81fa51678e0bbf7b21` plus the fixture overlay.
[replay.log](replay.log) records the actual five library hashes, Rust 1.95.0
invocation, Python version, accounts, roots and independent comparisons.

```sh
p=research/work-items/RE-009-i3910-native-state-fixture
(cd "$p" && sha256sum -c MANIFEST.sha256)
nice -n 17 taskset -c 7 bash "$p/replay.sh" "$PWD" work/receipt/target/debug/deps
```

The default five crate suffixes identify the recorded Cargo build. For another
build, append its five `crate_name-hash` stems to the command in the order
`hl_node`, `node_runtime`, `node115_abci`, `node115_db`,
`node115_rocksdb_checkpoint`. Use the matching dependencies of that `hl_node`
library. The replay builds only the probe with one codegen unit, writes data
under a temporary directory and removes it after the comparisons.

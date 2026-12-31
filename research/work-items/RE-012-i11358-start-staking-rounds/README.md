# RE-012 #11358 · The block round in the two staking trackers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. Integrated `hl-node`.

The [cancellation comparison](../RE-012-i11358-state-file-cancels/README.md)
used to supply two values before comparing its files. On the same input
the production writer kept the initial values. In the new disk test the
stake tracker read 31 after a block at round 17.

## Evidence

The block entry at ELF VA 0x5483850 receives the round in RCX and
loads the exchange into R13 at 0x5483867. These are the three stores
after the height update and before the first test of the freeze flag.

| VA | Source | Destination in the exchange | Named field |
| --- | --- | --- | --- |
| 0x54838f1 | RCX | +0x30 | locus.ctx.round |
| 0x54838f5 | RCX | +0xe08 | c_staking.stakes.current_round |
| 0x54838fc | RCX | +0xf28 | c_staking.jailed_signers.current_round |

[verify.py](verify.py) starts with the synthetic
[clock fixture](../RE-012-i11358-state-file-clocks/clocks.rmp) and sets
the two initial tracker rounds to 31 and 53, distinct from the context
round 15. It checks an exact round trip through the reader and writer.
The block entry, clock and post-only slices use
[the earlier interpreter](../RE-012-i11358-state-file-clocks/clocks115.py),
with the round supplied separately from the time. Three blocks start a
new bucket. Three others skip the periodic work. The writer at
0x5480950 emits all three new words every time.

On a fresh load each control skips one of the three stores in the
interpreter. Only the corresponding round stays at its original value.
Every control changes the file digest. The capture is read as data.

## Implementation and checks

`state_start::update` already has the height and round. When at least
one block has run since loading the original file, it now writes both
tracker rounds. A start without a block preserves the original bytes.
Only these two fields of `c_staking` advance. There is no new local
format or epoch calculation.

For each [row](rounds.tsv) the columns are starting SHA-256, elapsed
milliseconds, requested round, new-bucket bit, height, and SHA-256 of
the entire written file. The Rust integration test creates the input
independently. It applies empty blocks through `NodeEngine`, compares
the file directly from `write_state`, checks the complete staking
structure and bucket change, persists, reopens and requires the same
bytes again. It includes both sides of 2^32 and the largest u64. The
test sets no output fields before checking the digest. In the old
action harness the two assignments are now assertions.

## Offline reproduction

Linux x86-64, Python 3.12, Rust 1.95.0. From the repository root with
the pinned read-only input and vendored dependencies, run

```sh
p=research/work-items/RE-012-i11358-start-staking-rounds
(cd "$p" && sha256sum -c MANIFEST.sha256)
unshare -Urn python3 -B "$p/verify.py"
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
unshare -Urn bash -ec '
  ip link set lo up
  test_node() {
    cargo +1.95.0 test --locked --offline --message-format short \
      --manifest-path src/hl-node/Cargo.toml "$@"
  }
  test_node --test state_file_start --test block_actions --test abci_state_file \
    --test checkpoint_spot_books_orders --test state_file_cli_115 -- --test-threads=2
  test_node --lib -- --test-threads=3
'
```

[Selected results](offline.log) separate runs on this change from
local combinations. The library on the base has a separate failing
account-class test. The tests use a private build tree and isolated
loopback. They do not exercise a public network.

This comparison covers the named file projection for these blocks.
It does not check the entire begin step, election logic, epoch value
insertion, other staking transitions or a full executable rebuild.
No component gate is requested. A next question is when each tracker
rotates its history relative to these unconditional round writes.

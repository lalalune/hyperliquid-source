# RE-012 #11358 and #3912 offline action decoder dependency

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The current RPC integration in #11360 could not build at
3fa6a135961fe836884a22a9c5c963e15c03d50f. The action decoder now uses
bytes 1.11.1 at 8d79c9230d. Cargo ignores a dependency's workspace patches.
The integrated root selects bytes 1.12.2 for Tokio. The two requirements
could not resolve against that single patched registry source offline.
See `failure.txt` for the original diagnostic with only the checkout path removed.

The exact action dependency now refers directly to the repository's copy of
1.11.1, previously selected by the decoder's standalone patch. Tokio still uses
1.12.2. The standalone decoder and the comparison harness retain their lockfiles.
This keeps the decoder's source dependency stable while permitting both source
identities in the integrated offline build. The binary evidence for the decoder,
including the drop at 0x20934c0, belongs to RE-010-alt-action-deserializers.
No new comparison windows or release gates are claimed.

Run these from the repository root with Rust 1.95.0 and Python 3.

```sh
python3 -B research/work-items/RE-012-i11358-offline-transaction-bytes/replay.py
python3 -B research/work-items/RE-010-alt-action-deserializers/rebuild.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-alt-trading-action-deserialize/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

The edge checks reject both a substituted version and a substituted manifest
directory. The stored comparison replay checks the target and original compiled
bodies. It does not prove whole-node parity.

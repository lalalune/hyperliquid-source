# RE-002 node 115: the alloy-chains chain ID table (NamedChain::from_chain_id)

Issue #11390. Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result: 1 window, 2,446 bytes (0x141eda0), equal outside its one relocation field; the 480 entries of its switch
table are equal.** The function is published-crate code, `alloy_chains::NamedChain::from_chain_id` of alloy-chains
0.2.37 (0.2.36 has the same chain list and builds the same body). It is registered with dependency `vendored-crates`
under component `foundation`: no first-party credit. This packet closes no gate.

## Observations

Raw commands and outputs are in `offline.log`.

- 0x141eda0 takes one u64 and returns it unchanged when it is a known chain ID, else 0: a decision tree of
  compares, bit tests and one switch table over 1 to 480. That is `Option<NamedChain>` for a `#[repr(u64)]` enum whose
  discriminants are the chain IDs, as alloy-chains has generated it since 0.2.35.
- `control.py` steps the node function, read as bytes and never run, for every ID that releases 0.2.33 to 0.2.40
  list. The node knows 201 IDs, exactly the list of 0.2.36 and 0.2.37; 0.2.35 lacks 2 of them, 0.2.38 adds one.
- 0.2.36 and 0.2.37 differ only by `Chain::is_bsc` and its test, so this function cannot tell them apart. The probe pins
  0.2.37.
- The owner table has no caller for 0x141eda0 and no evidence of its own; no direct call to it was found. Which node
  code reaches it is not established.

## Method

`rebuild.py` is the comparison of RE-001-node115-alt-l1map-ops with the published-crate constant rules of
RE-002-node115-alloy-trie-genesis and the switch table check of RE-001-node115-alt-vote-ordering. from_chain_id is not
generic, so ThinLTO leaves it in the objects of the alloy_chains crate; those are scanned as well as the probe binary.
`register.py` writes the window into `research/byte-windows/rust-alloc-p01-alloy-chains.json`.

## Reproduce

Run `python3 rebuild.py` in this directory to replay the comparison from `bodies.bin`, or
`python3 rebuild.py --build DIR --write --discover` to compile the probe with cargo +1.95.0 into a fresh DIR. The
control needs the unpacked crates.io tarballs of the releases to compare. The test is
`python3 tools/run_tests.py --only tests/test_alloy_chains_named_115.py`.

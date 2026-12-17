# RE-009 · chained per-user map iterators: nine functions matched

Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured executable is only read statically. No gate changes.

## Result (offline.log, records.json)

Nine functions, 15,306 bytes. Every byte outside relocation fields is equal. Seven windows, 12,406 bytes, are
newly registered; the two size_hint copies 0x229e160 and 0x229e7c0 were registered by another packet first.

| node | bytes | compiled function | credit |
| --- | ---: | --- | --- |
| 0x229bce0, 0x229cf20, 0x5ab8240, 0x5ab8bd0 | 2,442 each | next of the all-users chain | dex-registry |
| 0x5ab9560 | 1,628 | size_hint of the all-users chain | dex-registry |
| 0x229e160 | 1,628 | size_hint of the all-users chain | none, already registered (node115-chain-hints-229e160) |
| 0x5b798d0, 0x5b86af0 | 505 each | collect of the all-users chain into a Vec | dex-registry |
| 0x229e7c0 | 1,272 | size_hint of the one-user chain | none, already registered (node115-chain-hints-229e7c0) |

## What fixed the source

- all(): two maps of user to (id to row) are flattened and chained, and (user, id) is collected. Rows are
  96 and 112 bytes, outer rows 56 bytes, the user is 20 bytes.
- The map iterator implements FusedIterator and size_hint. Without FusedIterator, next clears the exhausted
  outer iterator and is 2,481 bytes.
- The user is copied into the inner closure. Capturing the reference gives 2,295 bytes; binding the user by
  value in the closure pattern gives the same code as the committed probe.

variants.py rebuilds these controls; its output is the last part of offline.log.
- one(): the same two maps looked up for one user, flattened, and each row converted with a context.

## Merged callees

In the four next functions both outer iterators call one node function. The probe has two, for two map types,
with identical bytes and relocations down to their callees. The harness accepts such a pair only under that
test (identical() in harness.py) and stores it as merged in records.json. The test file checks that the same
records fail without it.

## Inferences

- Credit: the eight all-users functions are reached through 0x2d2e980, 0x2d2ec90, 0x5a10db0 and 0x5a11390
  from 0x2bf8ae0 and 0x54db480, which load a Location in l1/src/dex_registry/perp_dex.rs.
- The one-user function is reached through 0x236d510 and 0x2b7d0a0 from 0x2a56420. No source file is
  established there.
- Type names, and the row contents beyond their size and leading u64 key, are stand-ins.

## Not matched

- 0x229c670 and 0x229d8b0, next of the one-user chain: the probe has the right 2,224 bytes but moves the
  converted 120-byte row differently (613 of 2,192 bytes differ). Other row layouts tried in scratch did not
  change that and are not part of this packet.
- 0x236d510 and 0x23792e0, the one-user collect: 664 bytes in the probe, 721 in the node.
- 0x2369600 and 0x2346690, the other copies of the all-users collect: 15 of 461 bytes differ in the move of the
  first item.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-user-chain-iterators/check.py --out SCRATCH_DIR
    python3 -m unittest tests/test_abci_config_readers_115.py

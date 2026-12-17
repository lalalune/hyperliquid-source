# RE-012 #11361  Unsupported /info replies

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The earlier [failure analysis](../RE-011-node115-hl-node-rpc-failures/README.md) identifies two HTTP 500 paths. The replay checks the common unwind extent and status moves against the pinned ELF. It rejects substitutions of 499 and 501. These instructions establish the failure status. They do not identify the missing fields or prove which particular requests the original node would reject.

The local server previously returned a book summary for webData2, aggregate staking balances for delegations and checkpoint checksums for fileSnapshot. None implements the requested operation. Following #11361, http_server.rs leaves these three requests on the existing unsupported path after body validation and the local access check. Their success payloads, a snapshot writer and full synchronized state are still missing. The error JSON is a local diagnostic. DelegatorSummary is a separate, live query.

Checkpoint and order assertions remain in the tests. The follower now has a named market for asset 7 and queries openOrders across synchronization and process restart. The order book test reads the mid and order directly. The snapshot tests use the stored checksum and check height and root through health. No captured execution or public traffic was used.

## Replay

From the repository root, run the following commands.

```sh
p=research/work-items/RE-012-i11361-unsupported-info-responses
python3 -B "$p/replay.py" | diff -u "$p/observations.txt" -
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test info_state --test e2e_node_runtime --test loopback_processes --test orderbook_and_spot_api --test staking_actions --no-fail-fast
```

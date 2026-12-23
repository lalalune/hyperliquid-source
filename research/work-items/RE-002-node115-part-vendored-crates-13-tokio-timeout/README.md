# RE-002 part vendored-crates-13: four tokio::time::timeout instances (0x2b14380..0x2b149c7)

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read only; never executed.
- Issue: #11389 (part vendored-crates-p13).
- Result: 4 complete FDEs that had no window, 1,582 bytes, 1,430 raw-equal, 38 relocation fields masked,
  relocation-qualified, dependency `vendored-crates` (tokio 1.53.1 generic code, not first-party credit).
  The part list labelled them with a `TcpStream::connect_mio` neighbour; that label is wrong.

## What the windows are

| start | bytes | raw-equal | F (the node future) |
|---|---:|---:|---|
| `0x2b14380` | 411 | 379 | 0x48 bytes, no drop glue |
| `0x2b14520` | 374 | 330 | 0x4e0 bytes, dropped through 0x2ac0500 |
| `0x2b146a0` | 374 | 330 | 0x428 bytes, dropped through 0x2a9d0a0 |
| `0x2b14820` | 423 | 391 | 0x58 bytes, no drop glue |

All four are `tokio::time::timeout::timeout::<F>` (tokio 1.53.1): `Timespec::now`, an overflow-checked
deadline, `Sleep::far_future` on overflow, the current scheduler handle with the timers-disabled panic, then F
moved into the `Timeout` at +0x70. The same family as 0x2b13e50 in
[RE-011-i3922-evm-rpc-tokio-timeouts](../RE-011-i3922-evm-rpc-tokio-timeouts/README.md).

Observations (offline.log):
- Two independent builds at codegen-units 16 (tm-4, tm-5) select the same four bodies; every byte outside the
  relocation fields equals node #115.
- The node cleanup decides the harness futures: in the 0x4e0 instance both landing pads end in
  `drop_in_place::<F>` through a pointer, with one shared tail and two terminate calls, so the drop may unwind.
  In the 0x48 instance the only landing pad drops the scheduler handle; F is never dropped.
- Harness `n/src/tmo.rs`: `Fut<N>` (`[u64; N]` plus a `Vec<String>`, with a `Drop` that calls through an opaque
  fn pointer) for the two large ones, and `Plain<N>` (`[u64; N]` only) for the two small ones. Both are build
  devices that reproduce size and drop shape; they are not the node types.

Inferences, not proved: RE-001 owners.tsv lists these extents as `component:node-runtime` by
`callers-first-party`. Each has one caller: 0x2cafbbf and 0x2cb08bb (in 0x2cad9b0), 0x2cc5265 (in 0x2cc1120),
0x2cb20b3 (in 0x2cb1eb0). The futures are first-party; the bodies are tokio's, so the windows carry dependency
`vendored-crates`. The real F types are not identified; any F of the same size and drop shape gives the same body.

Not done: relocation destinations are masked, not resolved. The harness also holds `spawn_n` (`tokio::spawn` for
0x3a8- and 0x398-byte futures, aimed at 0x2b13a30 and 0x2b13c40). It does not match yet: the harness inlines the
scheduler `Handle::spawn` calls (830 bytes), while node #115 keeps them out of line (515 bytes). Those two
extents are not in `packet.json` `only` and are not claimed. The harness keeps the hyper client, server and
key-value members of the spawn-blocking harness it was copied from.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-tokio-timeout/census.py
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-tokio-timeout/census.py --build OUT
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-tokio-timeout/census.py --write OUT1 OUT2
python3 tools/run_tests.py --only tests/test_part_vendored_crates_13_tokio_timeout_115.py
```

The first command verifies the stored records against the capture. `--build` needs network access to crates.io
(cargo fetch) and an empty OUT directory.

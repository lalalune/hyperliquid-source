# RE-008: drop code of two accept futures, their lock record, a channel task and `Outbound`

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only: neither the captured binary nor the probe is run. No gate change. Slot consensus-evm-alt.

## Result

`verify.py` builds this crate with rustc 1.95.0 (ThinLTO, overflow checks, 16 codegen units, empty `CARGO_HOME`) twice.
Five complete .eh_frame FDEs, 2,661 bytes, equal the compiled bodies outside relocation fields: 2,236 bytes raw-equal,
0 non-relocation differences. With the #115 destinations filled in, each body is the #115 FDE exactly.

| FDE | bytes | raw-equal | function | component / dependency |
| --- | ---: | ---: | --- | --- |
| `0x57e22a0` | 741 | 691 | drop of `Outbound`, `Status` inlined | consensus |
| `0x2a9e0f0` | 570 | 441 | drop of an accept future | node-runtime / rust-core |
| `0x2a9fca0` | 570 | 440 | same compiled body, other lock and connection types | node-runtime / rust-core |
| `0x5a8ec60` | 430 | 370 | `Arc::drop_slow` of a lock record | foundation / rust-alloc |
| `0x5a3ede0` | 350 | 294 | drop of a channel task | consensus / rust-core |

Components: the only direct caller of `0x2a9e0f0` and `0x2a9fca0` is `Connections::new` 0x2ad5020, of `0x5a3ede0` the peer
sender 0x5a7c4d0, and of `0x57e22a0` the drop of `Task` 0x57e1ec0. Callers of `0x5a8ec60` have several owners.

## Observations (#115)

- `0x57e22a0` has seven variants. Six own something and use the jump table at 0x9357cc, whose entries equal the compiled
  table. It is the type that RE-008-node115-consensus-identity-batch-17 bound but did not match; its registered copy
  0x5a4bfb0 calls the drop of `Status`, this one contains it.
- The accept futures keep their state byte at +0x33a. State 0 drops the handle at +0xc8, an optional pair at +0xd8, the
  handle at +0xd0, the request at +0x28, the TCP stream at +0 and the value at +0xa0. State 3 first drops the waiting accept
  at +0x198 and the connection state at +0xe8, then the last three. Other states own nothing.
- `0x5a8ec60` frees 0x6f0 bytes. The payload is the lock record of RE-008-node115-alt-lock-records-5a8bec0 with one more
  payload form: an optional shared handle (+0x6d0) and byte buffer (+0x6b0), absent when the capacity is 1 << 63.
- `0x5a3ede0` keeps its state byte at +0x61. State 4 holds a tokio sleep at +0x88 (dropped when the bytes at +0xf8 and
  +0x100 are both 3) and a shared buffer at +0x68, and clears the byte at +0x60. States 3 and 4 then drop the same fields as 0.
- The calls to 0x5a8c0f0 and 0x5a8e7c0 in `0x5a3ede0`, and to `close` in the futures, have no call-site entry in
  .gcc_except_table: they cannot unwind. Declaring one of them as unwinding changes the compiled body (the source control).

## Inference and unknowns

- `src/bin/futures.rs` is a layout model, not recovered source. All names are ours. `At` and `Field` views fix the observed
  offsets and drop order; the real future types, their locals and the lock wrapper are not identified.
- `src/bin/outbound.rs` repeats the types of batch 17. Their names and the split of plain fields are descriptive.
- Callees that stay out of line in `futures.rs` are opaque stand-ins named after the #115 function they replace; only the
  call position and destination are checked. `up` owns the shared byte buffer so that its slow release is an import.
- Codegen units: 8 and 16 give all five bodies. With 1, 2 or 4 `Outbound` has 717, 889 or 723 bytes, and with 1 the lock
  record differs in 3 bytes; the other three match at every count (units.log).

## Reproduce

    python3 -B research/work-items/RE-008-node115-alt-future-drops-2a9e0f0/verify.py
    python3 -B research/work-items/RE-008-node115-alt-future-drops-2a9e0f0/verify.py --self-test

Tests: `tests/test_alt_future_drops_115.py`. The crate is MIT.

## Registration (2026-12-25)

`research/byte-windows/consensus-evm-alt-w2.json` registers 3 FDE(s) of this packet. The others reached main in these shards first;
this packet stays an independent rebuild of them and does not count them again:

- `0x2a9e0f0`, 570 bytes: `rust-core-p04-drops.json`
- `0x2a9fca0`, 570 bytes: `rust-core-p04-drops.json`

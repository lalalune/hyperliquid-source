# RE-004 #3908 · Rows of restarted gas auctions

Component `assets`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives the open `Vec` collector `0x3d72dd0`, which had no
comparison window? Its closure `0x42306f0` is covered by
[RE-004-gas-restart-115](../RE-004-gas-restart-115/).

| FDE | Function | Bytes | Raw-equal | Relocation bytes | Differences outside fields |
|---|---|---:|---:|---:|---:|
| `0x3d72dd0..0x3d7332d` | `restart_rows` | 1,373 | 1,300 | 76 | 0 of 1,297 |

The 40-byte exception table is also equal.

## Findings

- The body is `Vec::from_iter` for `iter_mut().enumerate().filter_map(..)` over states of 0x50
  bytes. The search for the first row calls the closure `0x42306f0`. The loop after it has the
  closure inlined. The closure in this build is `<&mut F as FnMut>::call_mut` and equals
  `0x42306f0` outside relocation fields (555 bytes).
- A row has the position, the optional four bytes that move from `+0x40` to `+0x45`, and an optional
  amount in token units. The value 2 at `+0x10` is `None`.
- `0x422cff0` gets a bucket and a closure with four references, to `+0x28`, `+0`, `+0x20` and
  `+0x38`. As a function with a type parameter it is called directly, as in the node. Without the
  type parameter the same source calls it through a GOT slot, which is one byte longer.
- The helpers for time, scale and period are in another crate without `#[inline]`, so they are
  inlined after the ThinLTO import. The milliseconds are the sum of two helper results, seconds
  times 1000 and the fraction. One function for both gives another instruction order.
- A token without a row panics at `l1/src/spot_meta.rs:119:33` (`0x64768d8`).

## Harness

`restart_rows.rs` holds the collector, a second user of it and two other users of `restart`.
`callee.rs` has the helpers. `jem.rs` has the allocator calls. ThinLTO, 16 codegen units, no other
flags.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 with target x86_64-unknown-linux-gnu.
  The behaviour tests cover the time conversion, new and old periods, overflow of the product and
  a missing token.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no
  window. After: equal length and no difference outside relocation fields. Each single-bit change
  outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The
  node was not run.

```sh
python3 -B research/work-items/RE-004-node115-gas-restart-rows/verify.py
python3 -B tools/run_tests.py --only tests/test_gas_restart_rows_115.py
```

The verifier builds twice, runs the tests, compares, and requires `bodies.bin` and `census.json`
to be reproduced.

## Limits

- The operands in relocation fields come from the target. They are recorded and not proved. Panic
  locations and the table of powers are not compared here.
- Callees are not part of the claim. `timed` is a stand-in with 2,006 bytes, the node's `0x422cff0`
  has 1,071 and also measures the time.
- Names and field meanings are inferred. Equal code does not prove the original source text.
- The owner is a lead. No gate changes. `identity` stays `false`.

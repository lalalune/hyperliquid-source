# RE-004 (`#3908`) p02a: eleven small node #115 functions

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The node was read, never run. No acceptance gate changes.

## Question

Can eleven uncompared functions near the assets code be reproduced from independently written Rust?

## Result

Yes: 11 complete functions, 2,608 bytes, 2,413 raw-equal, no difference outside relocation fields. Each
has its own compiled body. `0x54a8780` and `0x54a8800` are one generic function at two sets of field offsets.
Bytes per function are in [offline.log](offline.log).

| Function | Component | What it does |
| --- | --- | --- |
| `0x46a69d0` | assets | Debug text `Ntli(value, Perp)` |
| `0x46aa470` | assets | `PURR/USDC` for 0, `@i` below 100,000,000, else the hash sign and the rest |
| `0x4525870` | exchange | accepts a small map of at most 100 entries, else error `0x158` |
| `0x4525a80` | exchange | accepts a list of at most 10 rows of 0x98 bytes, else error `0x158` |
| `0x54a8780`, `0x54a8800` | exchange | collect rows of a state in parallel and sort them into a small map |
| `0x55cf460` | exchange | true when more than 15,811,200 s (183 days) have passed since a time |
| `0x59442e0` | orderbook | collects resting orders that no longer reduce the position of a user |
| `0x483c4a0` | consensus | field reader for `dry_run` and `latency_ema_jail_threshold` |
| `0x4545a30` | foundation, `rust-alloc` | `LinkedList<Vec<_>>::push_back`, 48-byte rows |
| `0x59450b0` | foundation, `rust-core` | drop glue of a key with a deque-or-tree small map |

## How the owners were chosen

The allocation list placed all of them near assets code. Callers decide the component here:
`0x4525870` and `0x4525a80` are reached from `exchange/impl_outcome_deploy.rs` (0x2c59960), `0x55cf460` from
`exchange/stake_requirement.rs` (0x543ef80), `0x54a8780` and `0x54a8800` from `action/vote_global.rs`
(0x5397b50, 0x538cd30), and `0x59442e0` from `book/impl_insert_order.rs` (0x5901dd0). `consensus` for `0x483c4a0`
is an inference from the field names alone.

## Modelling assumptions

- All type and function names are invented. Padding stands for fields that these functions do not read.
- The rows that `0x59450b0` and `0x4525870` drop are stand-ins with the observed sizes and owned parts.
- `0x55cf460` takes its time argument as a cell. With a plain reference the copy of the time moves behind the
  first call and the function is 357 bytes instead of 354. The real argument type is unknown.
- Functions marked as a boundary in the source only have the observed signature. Their bodies are not claimed.

## Limits

Relocation fields are masked in the comparison. `census.py --operands` prints, for every masked field, the
compiled symbol and the place that #115 refers to. These were read, not matched automatically.
`0x46dfe20` (259 B) is not claimed: five spellings gave 257 bytes with two registers swapped.

## Replay

    python3 research/work-items/RE-004-i3908-p02a-small-readers/census.py --verify --rebuild
    python3 -m unittest -v tests.test_assets_p02_packets_115

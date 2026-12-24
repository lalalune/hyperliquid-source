# RE-011 #3922 · Which members an `eth_getLogs` filter may have

Component `evm-rpc`. Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read statically; not executed.

## Observed

The filter visitor is FDE `0x26e6df0..0x26e9c27`, called at `0x1d6be42`, `0x1f671ac` and `0x1f67270`.
It compares each member name with five literals.

| Member | Seen test | Error block |
| --- | --- | --- |
| `fromBlock` | `0x26e73ba` | `0x26e952a` |
| `toBlock` | `0x26e741a` | `0x26e9597` |
| `blockHash` | `0x26e7050` | `0x26e93b9` |
| `address` | `0x26e70ee` | `0x26e9426` |
| `topics` | `0x26e7194` | `0x26e9319` |

Each error block formats ``duplicate field `…` `` (`0x43351a`) with that name. A name that matches none
reaches `0x26e7d4e`, which calls `0x2cf1270` with the five names at `0x6437248`. That function formats
``unknown field `…` `` (`0x444c91`).

## Change

`admit_log_filter` in `src/evm-rpc/src/handlers.rs`, which hl-node also uses, kept the last of two equal
members and ignored unknown ones. #18988 made it refuse the repeated ones. This packet's change also
refuses unknown ones, so `{"from_block":"0x1"}` is no longer answered as an unfiltered request.

## Not established

The reply text for these errors. Both servers answer the general `-32602` text.

## Check

    python3 -B research/work-items/RE-011-i3922-get-logs-filter-members/verify.py
    cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml --test get_logs_duplicate_filter_field

`verify.py` also flips one byte in each of 18 places it relies on and requires every change to be refused.

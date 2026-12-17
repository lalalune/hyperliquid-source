# RE-001 | Production monitor startup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis, offline compilation and local Rust tests only.

## Launch order

The two calls at `0x2aeb311` and `0x2cb6921` use `0x64e0eb8`.
The 283-byte routine at `0x1534ed0` starts a thread, detaches its handle,
then passes a 160-byte future and the 28-byte name
`monitor disk and api_secrets` to `0x15d6230`. The [previous launch
probe](../RE-001-node115-foundation-scheduled/README.md) tested only
the size and alignment of this payload. The [new implementation](../../../src/node115-base/src/production.rs)
also reproduces its release and the two distinct thread captures.

| Path | Spawn | Table | Size | Invocation | Work adapter |
| --- | --- | --- | ---: | --- | --- |
| Client | 0x15b6d10 | 0x64004d0 | 48 | 0x15b8cd0 | 0x155f8d0 |
| Periodic check | 0x15b7a80 | 0x6400510 | 40 | 0x15b91d0 | 0x155fae0 |

These are entries one and three of the [four thread tables](../RE-005-node115-dispatcher-table/README.md).
The first invocation zero extends the byte at +40 before forwarding it.
A u32 capture gave a 354-byte invocation, a bool gave 360 and the byte
gives the target 357. The original enum type is unknown. The periodic
invocation carries no argument. Both invocation bodies update the same
panic counter on unwind. The [verifier](verify.py) checks both pairs of
local-exec TLS fields against the 16-byte std definition and the independent
check at `0x5c9f140`.

The task table at `0x64012e8` selects poll `0x15d5b00`. It starts the
check on the first poll, detaches and waits 600 seconds. Pending writes
state 3 at +152. Completion releases the prior wait before the next
spawn. Nothing joins the previous thread. Both spawn errors reach the
standard thread panic at functions.rs line 131 column 29. The two work
adapters are supplied callbacks. No actual client, network, disk or
secret lookup was run.

## Validation

[Two builds](validation.txt) reproduce all 223 bytes outside the 15
four-byte relocation fields of the startup body, 227 raw bytes equal.
Four new dependency bodies add 2,550 bytes and nine windows are rechecks.
Only four-byte relocation fields are masked. The [records](records.json)
and [rebuilt bytes](rebuilt.hex) include the full comparisons and bindings.
The periodic poll differs in block order and cleanup at 476 versus 430
bytes. The wait poll is 953 versus 955. Both remain excluded. This is
partial static reconstruction. The [driver](driver.rs) retains an alternate
named submission and an erased task drop across an unwinding call to
avoid specializing the launch wrapper. Only documentation comments are
converted before inclusion. Neither driver nor captured binary is executed.
New code is MIT. Dependencies retain upstream licenses.

## Migration

The packet comes from [PR #11149](https://github.com/lalalune/hyperliquid-source/pull/11149)
at `7adac285933c50483f273e3400e0e67514ae64f7`, whose builds used edition 2024.
Both builds in the [log](validation.txt) use edition 2021 with rustc 1.95.0,
ThinLTO, optimization level 3 and checked overflow. The source needs one added
`Future` import. Tokio 1.53.1 is built
[without its signal and process features](../RE-001-node115-foundation-supervision/Cargo.toml).
The object bytes are unchanged. The verifier now carries the one
table check it used from the worker packet. That packet needs `tracing`, which
is not in the offline cache, so it is not migrated here.
Registered as one first-party Foundation window (283 bytes), 0x1534ed0. No gate change.

## Replay

`$deps` is a release dependency directory with tikv-jemallocator 0.6.0.
Run from the repository root.

```sh
stem=research/work-items/RE-001-node115-foundation
for i in a b; do
    w=work/production-$i
    CARGO_TARGET_DIR="$PWD/$w/tokio" cargo +1.95.0 build --offline --locked --release \
        --manifest-path "$stem-supervision/Cargo.toml"
    bash "$stem-production/build.sh" "$w/out" "$deps" "$w/tokio/release/deps"
    python3 -B "$stem-production/verify.py" "$w/out"
done
```

# RE-012 — When does peer admission see a new override file?

Component `node-runtime`, Linux x86-64 node #115. The only input is
`artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
Addresses and offsets below are hexadecimal. Linked VAs precede load bias.

## Evidence

Change types: non-ui

Proof of change: the [original metadata comparison](../RE-014-gossip-reload-115/)
left the first predicate unresolved and the [file loader](../RE-012-node115-gossip-file-reload/)
required a caller to trigger each check. The [tracker](../../../src/node-runtime/src/gossip_config.rs)
now owns the startup override path, the last UTC check and the last parse
failure. The [connection registry](../../../src/node-runtime/src/connections.rs)
installs a fixed or file-backed source and checks the latter between role
admission and capacity. Replacing the source preserves active IPs and
the ABCI budget. The [file decoder](../../../src/node-runtime/src/gossip_config/file.rs)
keeps the startup checks separate from later successful replacements.

Test results and runtime logs: [validation.txt](validation.txt) records
the builds, negative result and offline tests. The [new cases](../../../src/node-runtime/tests/gossip_live_reload.rs)
use temporary files with explicit modification times and UTC inputs.
They check equal and older times, a wall clock step backwards, a
nanosecond either side of the deadline, the maximum date, metadata
failure, invalid content and repair at the rejected timestamp, the
effect of replacing the chain and roots, role ordering, capacity,
reservation updates and removal of a watched source. Only rebuilt Rust
and static ELF readers ran. No keys, public connections, chain actions,
hosted CI or containers were used.

## Observed construction

The call at 56450c3 uses 57d25e0. At 57d260d metadata is sampled
through 64e0a10. Its success path reaches the file decoder at 57d263d.
The normal result is copied into an object with the following fields.

| Offset | Representation | Store or consumer |
| --- | --- | --- |
| 00..47 | decoded payload | 57d26ca..57d26ff, 57d3148..57d3178 |
| 48, 50, 58 | path allocation, data, length | 57d2703..57d270b, 57d2fbd |
| 60 | f64 5.0, bits 4014000000000000 | 57d270f, 57d2719 |
| 68 | initially zero date word of the optional check time | 57d271d, 154ce54 |
| 78 | previous parser error, initially null | 57d2725, 57d3104, 57d31a6 |
| 80, 84, 88 | accepted modification timestamp | 57d272d, 57d2739, 57d317f..57d3192 |

The branch at 56450d4 takes the file state into the 5645980 block.
The load at 56459ee from stack+240 corresponds to 1e0+60. The store
to +190 is 130+60. The two following vector moves cover +70 and +80
of this object. At 5645ad7 the wrapper starting at stack+120 gets
tag 0. Fixed roots receive tag 1 at 5645435. The a0-byte copy at
56458e3 and b0-byte allocation put the tag at shared pointer+10
and the tracker at +20. At 5a628fc a nonzero tag jumps over the
update. On the selected lock path 5a6291a supplies +20, 5a6291e
uses `node/src/gossip_config.rs:103:32` and 5a62925 calls 57d2f80.
See the [lock packet](../RE-001-node115-connection-gossip-reload-lock/)
and [role handoff](../RE-012-node115-gossip-listener-policy/).

## Two independent timestamps

57d2fa3 samples UTC through 64e0990. At 57d2faf the argument pair
is tracker+60 and the sample address. The slot 64e0008 points to
154ce40. The zero date at +8 immediately opens the gate. Otherwise
the [shared duration conversion](../RE-001-node115-foundation-cadence/)
receives 5.0. The time comparison uses signed date, unsigned second
and unsigned fractional word. The equal-second branch requires
deadline nanos **below** sampled nanos. The overflow path uses the
maximum date triple at 4679d0. Only the open arm at 154cfbe writes
the new sample. The file metadata call at 57d2fd0 is therefore after
the UTC state update. A failed stat still consumes a check.

The file comparison uses the [projected modification stamp](../RE-012-node115-gossip-mtime-precision/).
A metadata failure or a non-newer stamp returns without replacing
the last parser error. On newer input, the decoder called at 57d304d
is the same one used for initial load. Tag 2 goes to the diagnostic at
432625, drops an older error if present and stores the new one at +78.
The admission read at 5a62ae0 checks pointer+98 (20+78) and reports
the last failure via the format record at 443c67 before using the
current payload. A successful decode takes 57d311e, replaces the
payload, advances the accepted stamp, then releases and clears the
error. No startup chain comparison or root count check intervenes.
The role selector remains the startup chain passed through the listener.

## Reproduction

From the repository root on Linux x86-64 with rustc 1.95.0,
Python 3.14 and Capstone 5.0.7, use two separate target directories.

```bash
set -eu
p=research/work-items/RE-012-node115-gossip-override-cadence
d=work/runtime-gossip-115
for n in 1 2; do
  CARGO_TARGET_DIR="$PWD/$d/override-$n" CARGO_PROFILE_RELEASE_PANIC=abort \
    cargo +1.95.0 rustc --offline --locked --manifest-path src/node-runtime/Cargo.toml \
    --lib --release -- --emit=obj
done
python3 -B "$p/verify.py" "$d"/override-{1,2}/release/deps/node_runtime-*.o
export CARGO_TARGET_DIR="$PWD/$d/target" TMPDIR=/dev/shm
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --lib --test cli_and_workspace --test gossip_override --test e2e_node_runtime
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Comparison and limits

[records.json](records.json) retains eight FDE boundaries, offsets
and hashes, 272 selected instructions, 29 resolved operands, five
RELATIVE slots, the diagnostic location, full raw target body,
compiler relocations and 76 rejected one-byte mutations. The two
[rebuilt poll bodies](rebuilt.hex) agree. The 848-byte compiler FUNC
differs in extent from the 795-byte native FDE. No masking, byte
credit or full-scope gate is requested. The updated admission function
also differs, 1,855 versus 2,082 bytes. The callback at constructor
operand 148 still matches its complete 52-byte FDE.

The implementation exposes the saved load error to the caller. Native
log formatting, concurrency, lock contention, paths changing between
stat and read, other tracker users and the live async loop remain
outside this proof. The next question is how the second caller at
5a84ae9 propagates replacement peer sets to discovery.

# RE-012 · #11360 · Does the first outgoing RPC keep its bytes across a suspended write?

**Yes for the 17 inputs tested.** The #115 caller encodes once. After a partial
write and Pending it offers the unsent suffix on the same stream, charges
the frame once and passes the original request's response budget to the reader.

- Components `node-runtime` and `transport`. Pair A, non-UI, static evidence only.
- Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Initial base `898dd468d26a28d03d3d8bd0a01dc2da3c948a75`. Shared HEAD during
  validation was `c4db87ea0eec8e557ab3191dcd55b63777366089`. The focused
  diff in [validation.log](validation.log) was empty. All packet files are local.

The [B1 transcript](../RE-012-i11360-live-connection-wire/README.md) already
round-trips requests and runs framing separately. The [bootstrap replay](../RE-012-node115-gossip-nv-bootstrap/replay.py)
supplies the RPC result after the deadline conversion. Here the input is a
pair of bounds or a discovery flag. #115 constructs the request and carries
it through the encoder, frame writer and RPC re-entry in one interpreter heap.
No incoming body or decoded request seeds either producer.

## Observations

Addresses are linked ELF VAs. [FDEs](fdes.tsv) give exclusive ends, file offsets,
full-range digests and distinct observed PCs, including stops. [Instructions](instructions.tsv)
retain 33 direct calls and 30 selected instructions. Names below are inferred
from the cited packets and the corresponding Rust types.

1. Within `0x5a82670`, enter the bootstrap check at `0x5a83620` with R12 and
   R14 pointing to the supplied inclusive bounds. Stores at `0x5a83658/63/6a`
   construct three little-endian words (0, first, last). Call `0x5a83698`
   passes this record at NV+0x1fa8. Alternatively the discovery check at
   `0x5a859be` leads to tag 1 at `0x5a859fd` and call `0x5a85a2c` with NV+0x2c0.
   Both call `0x5a6a640`. Tag 2 is a supplementary direct RPC input only.
2. The RPC copies 24 bytes to +0x20. The address built at `0x5a6aa2c` carries
   port 4002. At `0x5a6b1cf` the harness substitutes a ready stream for
   `0x5ab3b90` after checking the supplied four octets and port. The next
   write uses the copied request via +0x958 and selector zero at `0x5a6b4b8`.
   The path is `0x5861830 → 0x4e481b0 → 0x58241f0`, sizing at `0x5aaa740`
   then writing at `0x5aaab70`. Capacity equals body length. The caller moves
   the Vec pointer and length from +0xa38 to +0xa60 and calls `0x5ab6ce0`
   at `0x5a6b4ff`. The body poll `0x5ab5be0` constructs the five-byte header
   and calls the scripted write at `0x5ab67ec`. No other frame intervenes.
3. Each forced suspension returns byte 69. RPC offsets d88, d80, d7a, a18,
   d70 and d58 (hex) hold `03 03 03 04 03 03`. On re-poll the [signed table
   cells](resume.tsv) lead through `0x5a6ab4d` to `0x5a6b4f5`, bypassing
   encoding. The same buffer advances by the accepted prefix. The reader
   call at `0x5a6b78c` is the stop, before `0x5ab4390` runs. Its +0x20 limit
   agrees with the stored decoder budget. The two saved selector bytes become
   1 at 100,000,000 inclusive (rounds 242–251), versus 0 for 242–250.

| Request | u32 BE length · raw marker · body | Response limit |
| --- | --- | ---: |
| ClientBlocks 17–18 | `00000003 00 001112` | 20,000,000 |
| Peers | `00000001 00 01` | 10,000 |
| Status (supplied tag) | `00000001 00 02` | 120 |

[Raw observations](requests.tsv) include 15 ranges spanning 250/251, 16-bit
and 32-bit transitions through u64::MAX. Non-block fields first/last are
unused. Their 16 inactive bytes contain 0x9d. Cut 0 means immediate success.
All 197 interior byte cuts were tried once each. For a frame of n bytes and
a cut k, offers were n, n−k, n−k. All 214 runs reached the read boundary.
B1 and all seven 4002 dialer rows from [stored process captures](../RE-012-i11360-client-records-between-processes/wire.tsv)
matched byte for byte. [Six controls](controls.tsv) cover two branches
without an RPC and four single-byte interpreter overlays that change output.
The original ELF stays untouched.

## Reproduce

Run from the repository root with Python 3.14.10 and installed Rust 1.95.0.
The verifier uses the [frame harness](../RE-012-i3911-frame-writer-replay/verify.py)
and `tools/x86_115.py`. It reads the ELF as data. Only the Rust comparison
and build tools run natively. No socket, chain or captured executable is used.

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-i11360-pair-a
w=work/i11360-pair-a
mkdir -p "$w"
export TMPDIR="$PWD/$w" CARGO_HOME="$PWD/$w/cargo" CARGO_TARGET_DIR="$PWD/$w/build"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
python3 -B "$p/verify.py"
rustfmt +1.95.0 --edition 2024 --check "$p/compare.rs"
cargo +1.95.0 build --offline --locked -j1 --manifest-path src/net-utils/Cargo.toml --lib
rustc +1.95.0 --edition=2024 "$p/compare.rs" -L dependency="$w/build/debug/deps" \
  --extern net_utils="$w/build/debug/libnet_utils.rlib" -o "$w/compare"
"$w/compare"
```

[compare.rs](compare.rs) calls the existing [GossipRpcRequest](../../../src/net-utils/src/gossip.rs)
and [write_bincode_frame](../../../src/net-utils/src/tcp.rs) with typed
inputs. The synchronous sink returns Interrupted for the zero-progress
retry. Frames, offered lengths and response limits matched 214/214 without
masks. Async scheduling equivalence remains open. The log records versions,
input and output hashes, and dependency warning counts. The coordinator owns
repository-wide checks.

## Limits and next question

The NV prologue jumps to the selected producer with supplied live registers.
The harness re-polls the inner RPC directly. Connect, socket writes, time,
runtime handle, timers, formatting, allocation, release and memory primitives
are scripted. Peer choice, full outer dispatch, timing, error handling and
response decoding remain outside this trace. No live peer acceptance is inferred.
The focused catalogue lookup found existing exact starts for the codecs and
frame writers, none for `0x5a82670` or `0x5a6a640`. No compiled comparison,
two-build test, relocation or helper closure, new registry credit or gate
change is claimed. Which #115 caller, if any, selects Status as its first RPC?

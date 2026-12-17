# RE-002 #3929 · 96-byte server stream candidate

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two complete FDEs reproduce directly from distinct rustc 1.95.0 sections
in the [probe](harness/src/main.rs). Each section has zero relocations.
The linked copies also agree. All eight single-byte flips fail.

| #115 | Compiler symbol role | Length | Raw bytes |
| --- | --- | ---: | --- |
| `0x2e4beb0` | AsyncWrite::poll_flush | 5 | `31c031d2c3` |
| `0x2e4bf30` | AsyncWrite::is_write_vectored | 3 | `b001c3` |

## Receiver evidence

Both sites recur in the AsyncWrite table at `0x6452480` and the composite
table at `0x64524c0`. The latter repeats the five-slot write sequence after
the read method and points back to the former. Both have size 96, alignment
8 and the same 80-byte cleanup. The compiler emits the same prefix and
receiver size for public Hyper 0.14.29 AddrStream on Tokio 1.53.1. The
concrete node receiver and dependency revisions remain inferences.

In the 17,196-byte FDE at `0x2a66330`, the call at `0x2a699d2` takes 96
as its size. Six 16-byte transfers fill the result from stack offsets
`0xae0..0xb3f`. The pointer and table load at `0x2a69a52` form the pair
at stack offsets `0x19d0` and `0x19d8` passed on at `0x2a69a6c`.
The caller contains both `h2 cannot into_inner` and `Upgrade expects h1`
and six line/column records ending in `z_vendor/hyper/src/server/conn.rs`.

| Source records | Line and column |
| --- | --- |
| `0x64492d8`, `0x64492f0`, `0x6449330`, `0x6449318` | 880:9, 883:51, 886:17, 893:36 |
| `0x64462d0`, `0x64462f8` | 1066:64, 1078:33 |

These sites agree with the public Hyper 0.14.29 and 0.14.32 server files
(`src/server/conn.rs` SHA-256
`25e1b5dfbd74fd62b41800c49a9492f0f74bc20285c3783a6a2f8a1a9ffbb4cd`).
Lines 1072–1073 there pass the I/O value and buffer to Upgraded::new
and pending.fulfill. The path here is distinct from the client fork path
in the [send-request comparison](../RE-002-node115-tokio-map-send-raw/).

## Controls and limits

The [Hyper 0.14.16 control](../RE-002-node115-tokio-result-streams/)
produces the same short bodies but has a 64-byte receiver. Its
`src/server/tcp.rs` (`1c900efe8328b345312ea467cc1ef837a36e3163b3f3032f6a1c10fddb4f2c9c`)
contains the stream and remote address. The 0.14.29 file
(`8ed09df1ccfb59d0c9ff2561acd0f3d5e2a03929c960f6923e208e08fb5f1806`)
adds the local address. A byte search alone cannot distinguish them.

The cleanup, read and write jumps and vector method agree outside ten
compiler fields. The checker rejects all 86 changed literals and each
omitted field. It verifies repeated close imports, Registration cleanup,
unwind, shutdown and errno imports. The shutdown method loads the
descriptor at +24, checks -1 and passes 1 to shutdown in all three
images. Its complete extents differ at 83 bytes on node, 80 in the
probe and 98 in the older control. Read, write and PollEvented cleanup
callees also differ in size. The extra 14-byte entry at `0x2e2f8b0`
follows the composite prefix. Its 16-byte literal differs from a
[separate TypeId build](harness/id.rs) despite matching load and return
instructions. [Records](records.json) preserve both values and the
support mismatches. No additional slot, callee, table, data or
whole-dependency credit is claimed.

## Offline replay

Use the [earlier build](../RE-002-node115-tokio-result-streams/README.md)
for each `--old-dir`. The new build requires the locked public crate cache,
rustc 1.95.0, pyelftools 0.33, Capstone 5.0.7 and GNU readelf.

```sh
packet=research/work-items/RE-002-node115-tokio-addr-stream-raw
(cd "$packet" && sha256sum -c MANIFEST.sha256)
for k in a b; do
    python3 -B "$packet/compare.py" --old-dir "work/http-tls31-$k" \
        --target-dir "work/addr-stream-$k" --build
done
```

Use a new directory per build. Omit `--build` for retained outputs.
Add `--strict-local` to require identical [local](local.json) file hashes.
Both clean roots passed strict replay and produced executable SHA-256
`50690b959d29c5dca796f7b2f5b3b3c8d1af0818fdf1791f6207ec1556478144`.
The [log](offline.log) comes from static inspection. Neither probe nor
captured node was executed.

# RE-012: the frame-read, chunk-write and greeting-write rebuilds with `tcp-reports` (partial)

- Component: `transport` (issue #3911)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Static analysis of the ELF and of our own compiler output; nothing is executed or linked against the target.
- Claim status: measurement only. No window is added or changed and no byte credit is created.

The issue asked to rebuild the [frame-read](../RE-012-node115-frame-read/README.md),
[chunk-write](../RE-012-node115-chunk-write/README.md) and [greeting-write](../RE-012-node115-greeting-write/README.md)
packets with the `net-utils` feature `tcp-reports` on and record the new sizes, because their `Cargo.toml` files enable
only `tcp-client` and `channels` while the #115 polls call the LZ4 timing observer `0x47855c0` (slot `0x64e7798`).

[run.py](run.py) copies each packet twice into a work directory, points its paths at this checkout's `src/`, adds
`tcp-reports` (with the vendored `serde_json` 1.0.152 patch it needs) to the second copy, builds both with rustc 1.95.0
and counts, per poll, calls to `Compression::record`, `Timespec::now` and `Timespec::sub_timespec`. It counts the same
calls in the #115 polls. Output: [offline.log](offline.log).

## Result

| Rebuilt poll | Bytes, off | Bytes, on | record / now / sub / timeout(), on | #115 poll | #115 bytes | #115 record / now / sub |
| --- | ---: | ---: | --- | --- | ---: | --- |
| `FrameRead::read_bytes` | 5,072 | 5,259 | 1 / 6 / 3 / 1 | `0x5ab4390` RPC, `0x2b788e0` listener | 6,077, 5,454 | 1 / 8 / 3 each |
| `Stream::write_body` | 3,629 | 3,732 | 1 / 5 / 2 / 0 | `0x5ab5be0` client, `0x2b7a290` listener | 4,348, 4,755 | 1 / 5 / 2 each |
| `Stream::write_timed` | 3,430 | 3,615 | 1 / 4 / 2 / 0 or 1 | (chunk and greeting packets) | | |
| `Client::write` | 1,899 | 1,899 | 0 / 2 / 1 / 1 | `0x5ab2e60` | 3,053 | 0 / 3 / 1 |

`timeout()` counts direct calls to an out-of-line `tokio::time::timeout::timeout`; it moves between functions from build to
build (for example `write_timed` calls it in the greeting packet but not in the chunk packet).

Observations:

- With `tcp-reports` every rebuilt read and write poll calls `Compression::record` once and gains two clock reads and one
  subtraction, like the #115 frame and write polls. `Client::write` does not change and, like `0x5ab2e60`, has no
  observer call.
- The write body poll now has the same observer and clock call counts as `0x5ab5be0` and `0x2b7a290`. The frame poll
  still has two fewer `Timespec::now` calls than both #115 frame polls and one out-of-line `timeout()` call;
  `Client::write` has one fewer `Timespec::now` than `0x5ab2e60`.
- The RPC frame poll packet [RE-012-node115-rpc-frame-read-poll-partial](../RE-012-node115-rpc-frame-read-poll-partial/README.md),
  built with its own `controls.py ... landed` (it already enables `tcp-reports`), gives a 6,078-byte poll against 6,077
  with no out-of-line `timeout()` call and the #115 counts 1 / 8 / 3. So the clock-read gap of the frame-read packet goes
  with its call partition; which inlined callee holds the two extra reads is not separated here.
- Likewise the [client write poll packet](../RE-012-node115-client-write-poll-partial/README.md) (its own `net-utils` copy
  with `tcp-reports`, features `write,wframe,wconnect`) gives `Client::write` 3,021 bytes against 3,053 with the
  `0x5ab2e60` counts 0 / 3 / 1 and no out-of-line `timeout()` call; its `write_body` is 4,295 bytes against 4,348 with
  1 / 5 / 2.
- Sizes in the three packets stay short of #115; `tcp-reports` closes 187 of the 1,005 missing bytes of the frame poll against
  `0x5ab4390` and 103 of 719 for the write body against `0x5ab5be0`.

Limits: the builds use this checkout's `src/net-utils`, not each packet's original base, so the base sizes differ from the
sizes in those READMEs (for example 5,072 here against 5,130 recorded for the frame poll). The packets themselves are not
changed. Byte comparison of these bodies is not done here.

    python3 research/work-items/RE-012-node115-tcp-reports-sizes/run.py WORKDIR
    python3 -B research/work-items/RE-012-node115-rpc-frame-read-poll-partial/controls.py WORKDIR2 landed
    python3 research/work-items/RE-012-node115-tcp-reports-sizes/run.py --count WORKDIR2/release/frames
    (cd research/work-items/RE-012-node115-client-write-poll-partial && sh build.sh WORKDIR3 --features write,wframe,wconnect)
    python3 research/work-items/RE-012-node115-tcp-reports-sizes/run.py --count WORKDIR3/release/frames

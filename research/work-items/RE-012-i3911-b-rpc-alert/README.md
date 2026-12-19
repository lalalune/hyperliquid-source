# RE-012 · Issue #3911 · RPC response diagnostics and LZ4 timing

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Transport, base `ca525dd2bdd1548890075e17cafe9bb93f36adc2`. Linked ELF
virtual addresses, exclusive ends. This packet studies the single RPC
instance at `0x5ab4390..0x5ab5b4d` called by `0x59f8520`.

## What reaches the client?

[Earlier frame evidence](../RE-012-node115-frame-read/README.md) identified
the separate diagnostics. The client previously passed a no-op to the
frame reader on every call. [Client::read_response_with_alert](../../../src/net-utils/src/tcp/client.rs)
now forwards a caller-supplied handler through the response deadline to
the reader. As with the existing stream API, the handler receives a
candidate for filtering. The [global filters](../RE-012-node115-frame-read/tcp-critical-routing/README.md)
and delivery are outside this call boundary. Existing convenience calls
still discard alerts. The reconstruction retains typed downcasts.

The poll zero-extends the length into +0x58 before comparing against
+0x28 at `0x5ab4bfe`. Unsigned equality skips both diagnostics. The
rejection path borrows +0x58, +0x28 and the description at +0x30.
The call at `0x5ab4cec` uses slot `0x64e0b18` resolving to `0x150b310`,
read.rs line 35 column 13 and template `0x445e7d`. The subsequent error
uses `0x449e2b` and omits the description. In the Rust link ThinLTO
specializes the driver callback and places the alert template there.
The [checker](verify.py) follows this reference and compares its literal.
The callback keeps the formatting arguments live for inspection.
It does not implement the critical-message service.

[FrameRead](../../../src/net-utils/src/tcp/asynchronous.rs) now borrows
the saved length and converts the decoder result at the codec boundary.
At `0x5ab57d5` the decoder receives +0x68, +0x70 and +0x28, and the
error arm transfers the returned error word without another conversion.
The decoded length and wire length go to the observer through `0x64e7798`
at `0x5ab594e` after the second clock call. A plain frame bypasses both
samples. The expected earlier decoder at `0x477f8c0` is a referent only.

## State and comparison

[Records](records.json) include all seven dispatch tables. The outer
tag +0x48 has six entries. States 3, 4 and 5 resume at +0x228 (timed
header), +0xa5 (plain header) and +0x230 (body). These and the three
nested selectors +0x22a, +0x222 and +0x21d each use four entries. The
30 relative destinations land on instructions in each respective FDE.
Only the outer suspension edges are checked for their nested selector.
The [edge list](edges.tsv) records calls, RIP references, indirect
dispatch and FS accesses for both polls. A dash means no value resolved
in that column. The two dynamic slot-zero calls per side remain unresolved.

| Build | Bytes | Stack reservation | Calls |
| --- | ---: | ---: | ---: |
| Node #115 | 6077 | 0x2c8 | 99 |
| Registered earlier driver | 5130 | unmeasured here | unmeasured here |
| Current driver without tcp-reports | 5876 | unmeasured here | unmeasured here |
| Current driver with tcp-reports | 6074 | 0x2e8 | 98 |

The feature control changes the extent by 198 bytes. Only the reporting
link retains Compression::record. In development the reporting link
with the callback alone measured 6179 bytes. Sharing the saved length
gave 6131, then moving the codec error conversion gave 6074.
[Original linked Rust bytes](rebuilt.hex) are retained without masking.
The 3-byte difference in extent does not measure instruction similarity.
The typed error construction, critical handler ABI, register choices,
timing arithmetic, helper bodies, unwind tables and global data remain
open. No placement, twin credit, new window or gate change. The next
question is how to reconcile the formatted error at `0x5ab4d69` with
the public adapter's typed error.

## Evidence

Change types: non-ui

Test results: Run from the repository root with rustc 1.95.0 and GNU
objdump 2.42. The edition 2021 [driver](src/main.rs) links the existing
edition 2024 net-utils dependency with 24 units, one final driver unit,
release opt-level 3, ThinLTO, overflow checks and tikv-jemallocator 0.6.0.
The driver and captured programs are never executed.

```bash
p=research/work-items/RE-012-i3911-b-rpc-alert
bash "$p/rebuild.sh"
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features --release
python3 -B -m unittest -v tests/test_transport_b_*_115.py
bash research/work-items/RE-012-i3911-b-raw-timeout/rebuild.sh
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The [client regression](../../../src/net-utils/src/tcp/client/tests.rs)
admits equality, rejects a maximum u32 header without a body, checks
the quoted alert separately from the returned error, verifies disconnect,
then reconnects and rejects an LZ4 size violation without a second alert.
[Static controls](../../../tests/test_transport_b_rpc_alert_115.py) change
branches, arguments, slots, templates, source coordinates and resume tables.

Runtime logs: [Offline excerpts](offline.log) include the previous writer
regression. The new link moved writer addresses, so the raw-timeout
script compares [the new link](../RE-012-i3911-b-raw-timeout/after-rpc-alert.json).
Its original records remain at the base revision and in the packet.
The three writer extents are unchanged. Existing packet manifests track
the active source pins. No hosted CI or whole-component identity claim.

Re-check after later client changes: PR #12110 and
[RE-012-i3911-rpc-exchange-teardown](../RE-012-i3911-rpc-exchange-teardown/README.md#earlier-probes-after-the-clientrs-changes)
re-pinned `client.rs` and `tests.rs` here. `rebuild.sh` no longer builds
`--locked` on main, because net-utils now pins `serde_json =1.0.152`. With
a temporary 1.0.152 patch the client changes left all three outputs
unchanged. Main's other net-utils changes move link addresses away from
`after-recv.sha256`; body lengths are unchanged. That packet records the hashes.

Move to main's serde_json pin (2026-12-19): `Cargo.toml` now patches
`serde_json` to `src/global-constants/vendor/serde_json-1.0.152`, the
version net-utils pins, so `rebuild.sh` builds `--locked` again. The
regenerated `Cargo.lock` differs only in that version (1.0.154 to 1.0.152).
`after-recv.sha256` is refreshed to the outputs of this link, which are the
same on `7b25d1c5df` and `5de5e7f0fb`. The previous digests were
`823c4032…` (`records.json`), `9711d1da…` (`rebuilt.hex`) and `377bd10e…`
(`edges.tsv`). They changed because main's other net-utils changes moved
the link layout, not because of the client or the serde_json version (the
teardown packet's table shows the same outputs with and without the client
change). Against the original records kept here, every changed field is an
address: 49 code addresses move by -0x220, 8 data addresses by -0x200, the
template by -0x10e, and the 8 hashes derived from them follow. The rebuilt
body is still 6,074 bytes and 1,120 instructions; 225 bytes differ, in 126
runs of at most 2 bytes, all low bytes of RIP-relative displacements.
The non-reporting control still drops the observer and its `read_bytes`
body is still 5,876 bytes, but its digest moved from `ddd016b1…` to
`28b50b8e…`, so `rebuild.sh` now expects the new value. serde_json is not
compiled into that control (its dep-info lists 25 net-utils sources and no
serde_json file), so the change comes from main's net-utils layout.

# RE-002 · hyper-fork client: private patch recovered, first compiled match

- **Issue**: #3929. **Target**: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Question**: which source and build settings reproduce the `z_forks/hyper-fork` client code?
- **Build**: [harness](harness/): crates.io hyper 0.14.16 with [hyper-fork.patch](harness/hyper-fork.patch) applied
  by [setup.sh](harness/setup.sh), hyper-tls 0.5.0 (unchanged copy), hyper features
  `client server http1 http2 tcp runtime stream`, h2 0.3.26, tokio 1.53.1, tracing 0.1.41 with `log`,
  log 0.4.35 `max_level_off`. Release profile as recorded in the shared vendored-crates notes:
  `lto = "thin"`, `overflow-checks = true`, `strip = "symbols"`, no `opt-level` line. rustc 1.95.0,
  `-C save-temps`. The probe crate was built with `codegen-units` 1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 20, 28 and 40.
- **Credit**: eight dependency windows. No first-party credit and no gate change.

## Result

Eight complete FDEs match outside their relocation fields (11,920 bytes, 10,569 equal before relocation):

| Start | Bytes | Crate | Function |
|---|---:|---|---|
| `0x16b7af0` | 2,129 | futures-util 0.3.31 | drop glue of the `Map<MapErr<Lazy<...Client<HttpsConnector<HttpConnector>>...>>>` connect future |
| `0x14d10d0` | 1,980 | h2 0.3.26 | `Send::apply_remote_settings` |
| `0x16c44b0` | 1,980 | h2 0.3.26 | `Send::apply_remote_settings` (second copy) |
| `0x15c1060` | 1,801 | futures-util 0.3.31 | `FnOnce1::call_once` for the hyper-fork connect closure (ALPN pool update) |
| `0x152f0c0` | 1,108 | bytes 1.11.1 | `<BytesMut as BufMut>::put` |
| `0x16fac80` | 1,108 | bytes 1.11.1 | `<BytesMut as BufMut>::put` (second copy) |
| `0x15cf070` | 959 | futures-util 0.3.31 | `<Map<Fut, F> as Future>::poll` |
| `0x15c9140` | 855 | tokio 1.53.1 | `tokio::task::spawn` for a hyper-fork client future (see note) |

`0x16b7af0` landed first. The other seven were added after a matcher fix (see Relocation check).
`0x15c9140` matched only in a build of the same harness without the hyper `stream` feature (`codegen-units = 14`,
objects `fork-14` in [offline.log](offline.log)). The other seven match in builds with `stream`.
The same builds match 40 more FDEs that are on the part lists of other workers, for example `ConnectingTcp::new`
(`0x2e7c100`, 5,385 bytes). This packet does not register them; [offline.log](offline.log) lists them.

## The private patch

The patch was written from the target code (`RE-002-i3929-hyper-fork-patch-emulation` describes its behaviour) and
then checked against it:

- *Observation*: every `z_forks/hyper-fork/src/client/connect/http.rs` Location line (280, 287, 335, 364, 494,
  515, 546, 558, 576, 580, 648 to 712) and the one-line shift in `client/client.rs` fall on the same statements in
  the patched file.
- *Observation*: with the patch, `ConnectingTcp::new` (5,385 bytes, `0x2e7c100`), the drop of the
  `ConnectingTcpRemote::connect` future (295 bytes, three copies) and `connect` (`0x2e7db50`, 3,229 bytes) have the
  target length; `ConnectingTcp::new` is equal outside relocations.
- *Inference*: `Config` gained `url_to_socket_addr: Option<BTreeMap<String, SocketAddr>>`, set through a new
  `HttpConnector` method. `ConnectingTcp::new` takes the request URL, asserts that at most one key is a substring
  of it ("two matching urls {:?} {} {:?}") and hands the matching address to every `ConnectingTcpRemote`, which
  then prints "hyper-fork only trying {} on {}" and connects only there. The setter name and the exact statement
  text are not observable; only their effect on code and line numbers is.

## Build findings

- *Observation*: hyper feature `stream` is needed. Without it the target jump tables in
  `PipeToSendStream::poll` and `ClientTask::poll` (`0x15cd520`, now the exact length) become compare chains,
  because `Body` loses its fourth variant.
- *Observation*: different `codegen-units` values match different functions (offline.log). The remaining near
  misses (`PipeToSendStream::poll` 0x14e4320, `Checkout::poll` 0x1604e40, `poll_read_body` 0x14dc5d0) differ by
  calls that are direct in #115 and through the GOT here, or by one inlined `Error::with`: callee placement in
  another compilation unit, not source.

## Relocation check

[match.py](match.py) is the matcher of `RE-002-i3929-p01-clap-parser-help` with three additions: several builds
per run, owner rules by the first crate named in the symbol, and source paths compared below the crate directory
(registry, `z_vendor/`, `z_forks/` and relative fork paths), also inside tracing callsite metadata. The hyper rule
requires a `z_forks/hyper-fork/` path and refuses `z_vendor/hyper/` (hyper 0.14.32, used by axum). The first version left the directory prefix in front of an absolute `.../z_vendor/<crate>/src/` path, so it refused
Locations of vendored crates such as h2, bytes and futures-util. The prefix is now removed, while line and column
must still be equal. The per-window field counts are in [census.json](census.json) and [offline.log](offline.log).

## Limits

- hyper-tls-fork is 8 lines shorter than hyper-tls 0.5.0; that change is not reproduced here.
- Functions refused by the checker (listed in census.json) include jump tables and constant pools that the checker
  does not follow, so a refusal is not proof of a difference.

## Reproduce

Run `harness/setup.sh`, add `codegen-units = 3` for package `hl_hf_probe` to the harness release profile, then:

```sh
p=research/work-items/RE-002-i3929-p01-hyper-fork-client
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --manifest-path $p/harness/Cargo.toml \
  --target-dir work/p01-fork
python3 -B $p/match.py --generate work/p01-fork/release/deps
python3 -B $p/match.py
```

Each record in [census.json](census.json) names the build it matched in: `fork2-N` is the harness as committed with
`codegen-units = N`, and `fork-14` is the harness without the `stream` feature with `codegen-units = 14`.
Build each one into its own directory and pass all of them to `--generate`.

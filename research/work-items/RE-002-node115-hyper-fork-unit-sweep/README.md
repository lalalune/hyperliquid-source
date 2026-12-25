# RE-002 #3929 | HTTP client bodies from a codegen-unit sweep of the hyper-fork probe

- Component: vendored-crates (hyper fork, h2, http, futures-util, native-tls, openssl) and rust-core drop glue
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Claim status: observation for the byte and referent comparisons, inference for the generic instance names.
- Static analysis and local rebuilds only. The node and the probes were never run. No gate change.

## Result

20 complete FDEs (60,713 bytes) without an earlier window are equal to a rebuilt function outside its
relocation fields. [offline.log](offline.log) lists every start with its build, raw and fixed byte counts,
referent comparison and symbol. The largest:

| Start | Bytes | Build | Function |
|---|---:|---|---|
| `0x2e77b10` | 11,572 | adapter-12-4 | `hyper::proto::h1::role::Client::parse` |
| `0x17ad510` | 11,214 | adapter-13-8 | `h2::hpack::encoder::Encoder::encode` |
| `0x16d05d0` | 10,368 | dispatch-13-8 | `hyper::proto::h1::dispatch::Dispatcher::poll_catch` |
| `0x1604e40` | 7,017 | plain-28-16 | `hyper::client::pool::Checkout::poll` |
| `0x14f7200` | 4,713 | boxed-9-8 | `hyper::proto::h1::io::Buffered::poll_flush` |
| `0x2e65fc0`, `0x2e83070` | 4,439 each | adapter-12-4 | `hyper::proto::h2::ping::Ponger::poll` |
| `0x15c19a0`, `0x1735a40` | 3,205, 3,117 | adapter-13-8, dispatch-13-8 | `futures_util::fns::FnOnce1::call_once` |
| `0x14e4320`, `0x2a1bda0`, `0x175e530` | 2,309, 2,309, 2,324 | adapter-13-8, adapter-5-8, boxed-9-8 | `hyper::proto::h2::PipeToSendStream::poll` |

Only `0x16d05d0` has a byte window from this packet. The other 19 (50,345 bytes, `unregistered` in
[config.json](config.json)) were being worked on by other people on 2026-12-23. Their bodies and referents are recorded
here for whoever registers them.

`0x16d05d0` closes the 10,302-byte near miss of [RE-002-h1-recv-msg](../RE-002-h1-recv-msg/README.md).

## Builds

Build names are `<variant>-<probe codegen units>-<h2 codegen units>`; [builds.txt](builds.txt) has the 7 used.
The first version of this packet had 79 bodies from 15 builds. Main registered 59 of them from other packets
(mostly RE-002 hyper/h2 instances) before it landed, so they were removed here.
All use rustc 1.95.0, `opt-level = 3`, overflow checks, thin LTO, no incremental compilation, prefixed jemalloc,
hyper 0.14.16, h2 0.3.26, tracing 0.1.41 with `log`, log `max_level_off` and tokio 1.53.1. The variants,
created by [prepare.sh](prepare.sh), only change what the probe instantiates:

- `plain`: the HTTPS-only driver of [RE-002-node115-h2-prioritize-single-io](../RE-002-node115-h2-prioritize-single-io/README.md),
  unmodified crates.io hyper.
- `fork`: the patched copy of [RE-002-i3929-p01-hyper-fork-client](../RE-002-i3929-p01-hyper-fork-client/README.md)
  with the field-order and TLS-only patches of [RE-002-i3929-p01-hyper-fork-near](../RE-002-i3929-p01-hyper-fork-near/README.md).
- `adapter`: `fork` with the two patches of [RE-002-h1-recv-msg](../RE-002-h1-recv-msg/README.md).
- `boxed` ([boxed-error.patch](boxed-error.patch)): both requests return a boxed error, polled from the binary.
- `dispatch` ([dispatch-error.patch](dispatch-error.patch)): the boxing function is generic and defined in
  `proto/h1/dispatch.rs`, so the error vtable is emitted in the dispatcher's unit.

What decided `poll_catch` (observations from the same source at 12 or 13 probe units):

1. With 16 h2 units, `RecvStream::is_end_stream` contains `OpaqueStreamRef::is_end_stream` and is called through the
   GOT. With 8 it is a thunk that is imported, and the three calls are direct calls to the inner function, as at #115.
2. Without a use of the address of `drop_in_place::<hyper::Error>` in the dispatcher's unit, LLVM passes the error
   by value to a private copy (`mov rdi, [rsp+x]`, 10,414 bytes). With the vtable in that unit it passes the
   address (`lea rdi, [rsp+x]`), as #115 does, and the body has 10,368 bytes. *Inference*: #115 also emits an error
   vtable in that unit. The probe function is a build device, not a claim about the node's source.

## Referent comparison

For every relocation outside thread-local storage, [census.py](census.py) resolves the address the target uses and
requires each symbol to have one address. It then compares the address's content with the build's own definition:
functions (`code-equal`: same extent and equal outside relocation fields), `Location` records (`location-equal`:
same file under `src/`, line and column), other data (relocated words masked) and dynamic imports by name.
`external` symbols are defined in the precompiled standard library or jemalloc and are bound by name only.
Differences are counted in offline.log and are not claimed as matches. They are callees or data that this build does
not reproduce: other inlining or extent, TypeId and vtable words, tracing callsites.

Every `Location` record agrees except these, which show where the fork's source differs from hyper 0.14.16:

- `common/buf.rs` lines 42 and 63 in #115 are lines 45 and 66 in 0.14.16 (seen in `poll_flush`). The fork's
  file is three lines shorter above line 42.
- `body/body.rs:547:73` in #115 is `601:45` in 0.14.16, the `expect("just sent Ok")` of `Sender::try_send_data`.
  The code is equal; the fork has this expression at another place and column.

## Controls

`census.py --verify` rejects, for each function, one flipped fixed byte, one omitted relocation and the target shifted
by one byte. The test also turns the `lea` at `poll_catch` +0x276d back into the by-value `mov` and expects a mismatch.

## Limits

The unit counts are search results for this probe. They do not identify the node's crate graph or its unit counts, and
different functions need different counts because the node instantiates them in larger crates. Instance names give the
candidate type arguments; twins with the same body are not distinguished. The sweep covered `fork` at 1 to 32 units,
`plain` at 2 to 28 and the other variants at 5 to 18 with 8 h2 units.
Still different: the `connect_to` future 0x15b1340 (11,321 bytes; the nearest build gives 11,331 with another register
assignment) and `h2::proto::settings::Settings::poll_send` 0x24a2190 (4,708 bytes; the builds give 1,600 or 2,381 because
`apply_remote_settings` stays out of line). Unwind tables were not compared. No whole-ELF claim.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12.3, pyelftools 0.33. From the repository root with unused work paths
(about 8 minutes and 5 GB per set on 5 jobs):

```sh
p=research/work-items/RE-002-node115-hyper-fork-unit-sweep
for r in a b; do
  bash $p/prepare.sh work/hfs-$r && bash $p/build.sh work/hfs-$r work/hfo-$r
  python3 -B $p/census.py --replay work/hfo-$r
done
python3 -B $p/census.py --verify | cmp - $p/offline.log
python3 -B tools/register_census_delta.py $p && make catalogue
python3 tools/run_tests.py --only tests/test_node115_hyper_fork_unit_sweep.py
```

# RE-002: six HTTP rows of #11389 rebuilt with the node's own TypeIds (20,011 bytes), and the build of z_forks/hyper-fork

- Component ID: foundation; dependency: vendored-crates (http 0.2.12, h2 0.3.26, hyper 0.14.29, hyper 0.14.16 as the fork, axum-core 0.3.4). Issue: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Source: [harness/](harness), independently authored (MIT). Base commit: `4a5fcdd611`.
- Claim status: observation for bytes, unwind programs, exception tables, constants, panic locations and call destinations; inference for type names.
- Scope: static comparison. The node and the harness are not run. No gate is requested.

## Result

| Node function | Bytes | Equal without masking | Compiled function | TypeIds in it |
| --- | ---: | ---: | --- | --- |
| `0x14da3d0` | 513 | 485 | `http::Extensions::remove::<h2::ext::Protocol>` | h2 `ext::Protocol` |
| `0x16d0190` | 513 | 481 | the same | the same |
| `0x29f6e50` | 513 | 481 | the same | the same |
| `0x2a5f020` | 918 | 881 | `<http::Request<hyper::Body> as RequestExt>::into_limited_body` | axum-core `DefaultBodyLimitKind` |
| `0x2e5ef30` | 12,084 | 11,228 | hyper 0.14.29 `h1::role::Server::encode` | hyper `HeaderCaseMap`, `ReasonPhrase` |
| `0x2e7a850` | 5,470 | 4,914 | hyper 0.14.16 (fork) `h1::role::Client::encode` | fork `HeaderCaseMap` |

The six were partial rows: their code was right, but the 8-byte halves of the `TypeId`s in them differed. They are now equal outside relocation
fields, and every field resolves in the node. The new windows replace the old ones and keep them as `prior_candidate`.

## Method

rustc hashes the crate name, cargo's `-C metadata` value and the path of a type into its `TypeId`. `RE-002-i11389-typeid-http-stack` proves the
metadata values that the node's packages had. [harness/rustc_metadata.py](harness/rustc_metadata.py) is a `RUSTC_WRAPPER` that gives rustc these
values for five packages. This is needed because some versions of the node's dependency graph (such as libc 0.2.186 and memchr 2.7.4) are not on the
project's machines. The wrapper changes one number per crate and no code. The old partial rows were built with cargo's own values.

## The build of z_forks/hyper-fork

The fork is package `hyper` **0.14.16**, a path dependency at `z_forks/hyper-fork`, with the features `client default full h2 http1 http2 runtime
server socket2 stream tcp`, **itoa 1.0.11** (upstream 0.14.16 asks for 0.4) and **socket2 0.4.10**. Its metadata value is `599b44bcd6482ea8`.

- cargo hashes a path dependency with source kind 1 and the path below the workspace root. [typeids.py](typeids.py) has this checked against a workspace
  that cargo 1.95.0 built.
- [search/fork.rs](search/fork.rs) tries 102,453,120 builds (hyper 0.14.0 to 0.14.32, features, itoa, socket2, extra dependencies). One of them gives a
  constant of the node, `HeaderCaseMap` = `a0b6cf605cc1a8db60c4b0a171046df9`.
- Four types that the search did not use then match as well: `error::Error`, `upgrade::OnUpgrade`, `client::connect::http::ConnectError` and
  `client::pool::CheckoutIsClosedError`. The last is `e1a2599a524255d5097adc6853029f24`, the constant at `0x4559e0` that
  `RE-002-i11388-hyper-unit-grouping` (PR #20662) reports as its one difference by build identity.
- Each of 32 changed inputs (version, path, one feature or one dependency less, socket2 0.5) loses all five constants.
- `Client::encode` built from the fork is equal; the one of hyper 0.14.29 in the same build differs in 16 bytes, the `TypeId` halves.

itoa 1 has no `write` function, so the fork must have changed the line of `role.rs` that calls it. [setup.sh](harness/setup.sh) makes a one-line change; the
node's panic lines after it are not shifted. The text of that line in the node's source is not known; no compared row contains it.

## Limits

- Not equal yet: the five axum rows `0x14664c0`, `0x2a8e250`, `0x2a8e9e0`, `0x2cf0080`, `0x29624c0` and the row `0x29f7060`. They need the metadata value of
  axum 0.6.20, which is still unknown. Two more searches this round found nothing: tower 0.4.13 with 46,080 feature and pin-project builds, times
  serde_urlencoded, ryu, serde_path_to_error 0.1.8 to 0.1.19, sync_wrapper 0.1.1 and 0.1.2, matchit 0.7.0 to 0.7.3 and macros versions, and axum 0.6.10 to
  0.6.21 on the 400 smallest tower builds. Not tried: the axum features `headers`, `ws` and `multipart` (the node has no string of their packages).
- `records.json` (`referents`) says for each callee whether its compiled body equals the node's too. One does not: `tracing::__macro_support::__is_enabled`
  (`0x5cffdc0`, 413 bytes; 409 here).
- tracing's `__CALLSITE` statics of one function are merged into one `.data` section in both builds. A field into it is checked against the start of the
  section, as `verify.py` already does for unnamed constants with pointers.
- The three `remove` rows share one body, so nothing here tells their callers apart.
- `harness/Cargo.lock` differs from the node's lockfile where a version is not on the project's machines.

## Reproduce

From the repository root on Linux x86-64. The first two commands need only Python. The third needs rustc 1.95.0 and the packages of `harness/Cargo.lock` plus
hyper 0.14.16 in the cargo cache (or a directory source in `harness/.cargo/config.toml`, given to `setup.sh` as its argument):

```sh
python3 -B research/work-items/RE-002-i11389-typeid-rebuilt-rows/verify.py --controls
python3 -B research/work-items/RE-002-i11389-typeid-rebuilt-rows/typeids.py
sh research/work-items/RE-002-i11389-typeid-rebuilt-rows/harness/setup.sh && python3 -B research/work-items/RE-002-i11389-typeid-rebuilt-rows/verify.py --rebuild --controls
python3 -m unittest tests.test_typeid_rebuilt_rows_115
```

`verify.py` is the verifier of `RE-002-i11389-rayon-for-each-helpers` with three additions: a build may set environment variables that name files of
this packet, may keep the default symbol names, and the `.data` rule above. [offline.log](offline.log) is the output of `--rebuild --controls` and of `typeids.py`.

Next: find the metadata value of axum 0.6.20. The open functions of the fork belong to #11388. For open h2 functions outside the fork, the method of
`RE-002-i11388-hyper-unit-grouping` applies: read from the order of the node's functions which modules shared a codegen unit.

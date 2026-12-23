# RE-002 | hyper-fork client with the vendored dependency versions: both PoolInner::put copies, Buffered::parse and 5 more

- **Issue**: #11388 (forks), #11389 (vendored crates). **Target**: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node was never run.
- **Question**: why do the hyper-fork client bodies of the earlier census harness stay a few instructions away from #115?
- **Source**: the public crates and the fork patch of
  [RE-002-i3929-p01-hyper-fork-client](../RE-002-i3929-p01-hyper-fork-client/README.md) with the
  [field order](../RE-002-i3929-p01-hyper-fork-near/field-order.patch) of its follow-up. No new library source.
- **Credit**: 8 dependency windows, 19,686 bytes. No first-party credit and no gate change.

## Result

| Start | Bytes | Raw equal | Build | Function |
|---|---:|---:|---|---|
| `0x14dd780` | 910 | 784 | tls-5 | `h1::dispatch::Dispatcher::poll_flush` |
| `0x14f8a80` | 4,400 | 3,892 | inl-12 | `h1::io::Buffered::parse::<Client>` with `role::parse_headers` inlined |
| `0x15afd50` | 516 | 426 | all-24 | `client::dispatch::Callback::send` |
| `0x15f9e50` | 5,618 | 5,095 | tls-8 | `client::pool::PoolInner<T>::put` |
| `0x171d700` | 5,618 | 5,109 | tls-8 | `client::pool::PoolInner<T>::put`, second copy |
| `0x172a780` | 840 | 709 | tls-8 | `h1::conn::Conn::poll_shutdown` |
| `0x2631920` | 322 | 299 | tls-4 | `native_tls::imp::TlsStream::shutdown` |
| `0x2e96770` | 1,462 | 1,279 | tls-5 | `hyper::headers::add_chunked` |

Observation: all 8 functions have the length of the complete #115 FDE and equal bytes at every position outside their
534 relocation fields (2,136 bytes). 17,593 bytes are equal before any placement. `bodies.bin` holds the compiler
output with its fields unfilled, so the windows are relocation-qualified, not raw-equal.

The same builds also gave 67 functions that main compares through other packets by now
([hyper-h2-instances](../RE-002-node115-hyper-h2-instances/README.md) and the TLS sweep of #3922). Their records are
withdrawn here, so `--emit` over the listed builds finds more functions than this packet stores.

## What was missing (observation)

The remaining difference in `PoolInner::put` was one call. #115 calls `tokio::time::interval` (`0x5cefdf0`) through the
GOT. The p01 harness inlined it. `-C remark=inline` on tokio 1.53.1 shows the decision:

| tokio build | `sleep_until` into `internal_interval_at` | `internal_interval_at` into `interval` |
|---|---|---|
| p01 lockfile | inlined, cost 125 | refused, cost 370 (threshold 250) |
| this lockfile | not available, other codegen unit | inlined, cost 225 |

With the p01 lockfile `interval` stays a small wrapper, ThinLTO imports it into the pool and LLVM inlines it. With the
dependency versions that the #115 panic locations select
([versions.tsv](../RE-002-node115-data-objects/versions.tsv): parking_lot 0.12.3, smallvec 1.13.2, slab 0.4.9,
signal-hook-registry 1.4.2, httparse 1.9.4, futures 0.3.31, indexmap 2.7.1, hashbrown 0.15.2, openssl 0.10.73) rustc
merges tokio's units differently, `sleep_until` lands in another unit, and `interval` becomes the 379-byte body of #115.
Inference: a harness that wants #115 inlining needs the vendored versions of the dependencies of its dependencies too,
because they move the codegen-unit partition of the crates between them.

## Builds

[build.sh](build.sh) makes every build: rustc 1.95.0, thin LTO, overflow checks, `CARGO_INCREMENTAL=0`, `-C save-temps`.
`tls-N` drives hyper from the HTTPS client only, `all-N` also from an HTTP client and an HTTP/2 server, and `p01-N` is
`tls` with the p01 lockfile. `inl-N` is `tls` with an `#[inline]` hint on `proto::h1::role::parse_headers`. N is the
`codegen-units` value of the probe crate only. The builds used are named per record. Different units give different functions, because #115 instantiates these generics in larger crates; no single
value reproduces all of them. The committed records come from a second build in fresh directories; it gave the same
functions as the search builds.

The hint in `inl-N` is a build device, not a claim about the node source. #115 has `parse_headers::<Client>` inside
`Buffered::parse` (`0x14f8a80`). The builds without the hint give
`parse` bodies of 2,226, 2,478 or (all-2, all-5) 3,905 bytes. The hint puts the function in the unit of
its caller and gives the 4,400 bytes of #115 with 12, 16 and 24 units, and 4,301 bytes with 4 and 8.

## Checks

[compare.py](compare.py) searches the post-LTO objects (`--emit`) and replays the result offline (no arguments,
[offline.log](offline.log)). A function is refused unless

- every relocation symbol binds to one referent in the function (symbols that differ only in their hash stay apart);
- every direct call or jump target is an #115 FDE start or the PLT, and every GOT field points into `.got`;
- GOT slots with a dynamic symbol (`memcpy`, `write`, ...) carry the same name;
- constants that the object defines have the same contents at the address that #115 names,
  including string literals, masks, tracing metadata with its vtable shape, and panic Locations by line, column and
  path below the crate directory. Jump tables and writable callsites are not compared.

Negative controls: a flipped first and last fixed byte and a one-byte boundary shift are refused for every record.

- *Refused candidate*: `0x2a76af0` (11,153 B, h2 `Prioritize::poll_complete`) is equal outside its fields in build
  `p01-6`, but one symbol binds to two referents: #115 calls `std::panicking::begin_panic` for slab's "invalid key"
  at `buffer.rs:65:25` and `core::panicking::panic` elsewhere, while the build calls the latter twice. slab 0.4.9
  (edition 2018) gives `begin_panic`; the p01 lockfile has slab 0.4.12. No window is claimed here; [hyper-h2-instances](../RE-002-node115-hyper-h2-instances/README.md) compares it. With this lockfile the
  function has 10,773 to 10,821 bytes in the builds tried.

## Limits

- Equal code outside relocation fields shows the same generic body, not the same type arguments. Labels name the harness
  instance.
- Callee identity is checked by FDE start and one-to-one binding, not by comparing the callee.
- LSDA contents are not compared here; the bulk unwind run covers matched windows.

## Reproduce

```sh
p=research/work-items/RE-002-node115-hyper-fork-vendored-lock
labels=$(python3 -c "import json;print(*sorted({r['build'] for r in json.load(open('$p/records.json'))['records']}))")
sh $p/build.sh work/hyper-lock $labels
python3 -B $p/compare.py --emit $(for l in $labels; do echo $l=work/hyper-lock/$l; done)
python3 -B $p/compare.py
```

The build order decides which of several equal builds a record names; bodies do not depend on it except in hash-ordered
symbol names.


RE-011-i3922-forwarder-response-drops
=====================================

Refs #3922 (evm-rpc identity gate). New code is MIT.

Result
------

A clean-room rebuild matches 15 node #115 .eh_frame FDEs up to relocations: 2,906 B in total. All 15 are reached from the evm-rpc write-forwarder poll body FDE `0x17480e0..0x174bd5e`, which earlier evm-rpc packets already attributed.

The build uses:

- rustc 1.95.0, ThinLTO, codegen-units 256, tikv-jemallocator 0.6.0;
- hyper 0.14.16 with the client, http1, http2 and stream features, plus http 0.2.12 and h2 0.3.27;
- bytes 1.11.1 and futures 0.3.31;
- tokio =1.53.1 with the full feature set, the pin that the tokio lane packets use. With tokio 1.54.2 and only the time feature, the Timeout drop is 188 B. With tokio 1.54.2 and the full feature set, it is 243 B.

Totals:

- Raw-equal: 2,465 B.
- In relocation slots: 468 B (117 slots).
- Non-relocation differences: 0.

| window | B | raw-equal | function | direct callers |
| --- | ---: | ---: | --- | --- |
| `0x174d300..0x174d3c9` | 201 | 179 | `drop_in_place::<Result<http::Response<hyper::Body>, hyper::Error>>` | `0x174b581` in the forwarder |
| `0x174f040..0x174f0c0` | 128 | 89 | `drop_in_place::<http::Response<hyper::Body>>` | `0x174a97f`, `0x174b106`, `0x174bb7f` in the forwarder, tail jmp `0x174d37d` |
| `0x174e090..0x174e346` | 694 | 608 | `drop_in_place::<hyper::Body>` | tail jmp `0x174f07a`, forwarder `0x1749ab9` |
| `0x174fe20..0x174ff07` | 231 | 207 | `drop_in_place::<Option<Box<hyper::body::body::Extra>>>` | `0x174e260`, `0x174e333` in the Body drop |
| `0x174f360..0x174f41b` | 187 | 172 | `drop_in_place::<futures_channel::oneshot::Receiver<http::HeaderMap>>` | `0x174e319` in the Body drop |
| `0x174d520..0x174d57a` | 90 | 70 | `drop_in_place::<futures_channel::mpsc::Receiver<Result<Bytes, hyper::Error>>>` | `0x174e2c3` in the Body drop |
| `0x174e620..0x174e66b` | 75 | 59 | `drop_in_place::<http::Extensions>` | `0x174f09b` in the landing pad of `0x174f040`, and `0x174deb1` |
| `0x174e5d0..0x174e61b` | 75 | 59 | `drop_in_place::<http::Extensions>`, a second identical copy | `0x174ec70` in `0x174ec20` |
| `0x174e670..0x174e7ae` | 318 | 279 | `drop_in_place::<http::HeaderMap>` | `0x174f048` in `0x174f040`, plus `0x174de47` and `0x174dea5` |
| `0x174def0..0x174df5c` | 108 | 80 | `drop_in_place::<h2::share::RecvStream>` | `0x174e0ec`, `0x174e291` in the Body drop |
| `0x174eff0..0x174f032` | 66 | 46 | `drop_in_place::<http::Request<hyper::Body>>` | `0x174b609` in the forwarder |
| `0x174de10..0x174dec4` | 180 | 142 | `drop_in_place::<http::request::Parts>` | `0x174eff7` in 0x174eff0, forwarder `0x1749616` and `0x174b962` |
| `0x174d2a0..0x174d2fe` | 94 | 86 | drop of the `hyper::body::to_bytes::<&mut hyper::Body>` future | `0x174b620`, `0x174b72d` in the forwarder |
| `0x174d8d0..0x174d9b2` | 226 | 196 | `drop_in_place::<tokio::time::Timeout<to_bytes future>>` | `0x174a7a8`, `0x174ae22`, `0x174b859` in the forwarder, `0x174dc7b` in `0x174dc60` |
| `0x174f7f0..0x174f8d9` | 233 | 193 | `drop_in_place::<tokio::time::Timeout<Pin<Box<dyn Future + Send>>>>` | `0x1749e7b`, `0x174b706` in the forwarder, `0x174dbb8` in `0x174dba0`, `0x174f9be` in the unregistered poll body `0x174f8e0` |

None of these extents were registered in research/byte-windows* before this packet line (checked against every shard). This is dependency-type drop glue instantiated in the evm-rpc codegen unit. It was first credited to evm-rpc under the same convention as RE-011-i3922-evm-rpc-result-and-pair-drops-115. After review (2026-12-17) all 15 windows, their 97 FDE twins still registered in research/byte-windows/fde-twins-component.json (after the rule (h) retirement) and the 4 `Result<Bytes, serde_json::Error>` drops carry `dependency: vendored-crates`: they count in node #115 totals and the dependency table, not as first-party evm-rpc bytes.

History
-------

The first two commits of this packet rebuilt the windows with hyper 1.6 and http 1.x, and named the body hyper 1.x Incoming. That name was wrong.

- The Response and Result drops reach the body only through a relocation-masked call. So their bytes do not fix the body type.
- The body drop 0x174e090 dispatches over the four hyper 0.14 Body kinds, followed by the Body extra field:
  - Once, with an optional Bytes;
  - Chan;
  - H2;
  - Wrapped, with a boxed dyn stream.
- That body drop now matches exactly with hyper 0.14.16. This fixes the types listed above.

Observations (binary)
---------------------

- 0x174d300:
  - `cmp dword [rdi], 3` is the Err niche.
  - The error box is 0x18 B, with `mov esi, 0x18`: a boxed dyn cause plus a kind.
  - The Ok arm tail-jumps to 0x174f040.
- 0x174f040:
  - It calls the HeaderMap drop 0x174e670.
  - It drops Extensions inline, with the hashbrown RawTable drop at 0x16d4db0 and a 0x20 B box.
  - It tail-jumps to the Body drop 0x174e090.
- 0x174e090:
  - It uses a 4-entry jump table at 0x48052c over the Body kind.
  - It then tail-jumps to the boxed-Extra drop 0x174fe20.

Rebuild facts
-------------

The 0x174d2a0, 0x174d8d0 and 0x174f7f0 records were appended, in that order, after the first twelve. Their bodies.bin offsets are unchanged, because research/byte-windows/fde-twins-component.json binds to them.

These come from offline.log and variants.py. The alternative pins live in harness/alt.

- final: 15/15 windows qualified.
- futures_0_3_34: the Body drop stays 694 B but is not qualified. A newer AtomicWaker take uses a swap instead of `lock and`. The other 11 still qualify.
- hyper_0_14_32: 0x174d300 grows to 230 B, because the newer ErrorImpl carries connect_info. So the hyper 0.14 in node #115 predates that field. 0.14.16 is a census lockfile pin, not a proven exact version.
- bytes_1_12_2: HeaderMap becomes 315 B. The Body, to_bytes and to_bytes-Timeout drops keep their sizes but are no longer qualified. The boxed-future Timeout drop still qualifies.
- default_cgus, without `codegen-units = 256`: at this commit 10 of 15 qualify. 0x174e090 becomes 466 B, 0x174d520 1586 B and 0x174f7f0 200 B. 0x174d2a0 and 0x174d8d0 keep their sizes but are no longer qualified. Each added harness module and crate has changed how the default 16 codegen units partition. So this control only shows that partitioning matters.
- no_headermap_users: 0x174f040 grows to 396 B, because the HeaderMap drop is inlined.
- no_extra_users: 0x174d300 grows to 556 B, and the outlined Response drop disappears.

Inferences
----------

- The forwarder codegen unit has several users of the Response and HeaderMap drops. That keeps them outlined. The harness imitates this with four small extra drop users in module md.
- 0x174d8d0 drops the Timeout value first: the `to_bytes` future at +0x70, state byte +0xab. It then drops the Sleep inline: the scheduler handle Arc at +0, then a tail jmp to 0x174edb0, the `Option<tokio::runtime::Timer>` drop. Its landing pad calls the Sleep drop 0x174e570. Both helpers are registered by the tokio lane and are not claimed here. Module md4 rebuilds it as `drop_t::<Timeout<..>>`.
- 0x174d2a0 is an async state-machine drop. The state byte is at +0x3b. State 4 holds the first `Bytes`, with a drop flag at +0x38, and state 5 frees a `Vec<u8>` at +0x40. Nothing else is dropped. This is the hyper 0.14 `to_bytes` future over a drop-free 8-byte body argument. Module md3 rebuilds it as `drop_fut::<F>`, which inlines the drop of `to_bytes(&mut hyper::Body)`. The `to_bytes` future is identified by its bytes. The argument type `&mut hyper::Body` is inferred: any drop-free 8-byte argument whose body data is `Bytes` gives the same drop.
- Module md2 holds the Request<Body> drop and one extra user each for the Parts and Uri drops. That keeps the Parts drop outlined, calling an outlined Uri drop. It does not claim to be the original source layout.
- The forwarder sends with hyper 0.14 over http 0.2. The `http-0.2.12` panic paths in the binary are consistent with this.

Unknowns
--------

- The exact hyper 0.14 patch version. What is known is that it is before connect_info, and that 0.14.16 reproduces.
- The forwarder source that produces the Result.
- The helper `0x174ec20`, an Arc plus Extensions pair, is not matched here.
- The other forwarder future drops, 0x174dba0, 0x174dc60 and 0x174dad0, are not matched. 0x174dba0 awaits the 0x174f7f0 Timeout. Twelve guessed wrapper shapes built to 162, 182 or 184 B, against 186 B in the target. The target tests the unresumed state first. 0x174dc60 is an async fn that awaits the 0x174d8d0 Timeout. Its state byte is at +0x1b2 and the Timeout is at +0xa0. Four guessed wrapper shapes built to 147, 168, 127 and 168 B, against 146 B in the target.
- The http::Uri drop `0x174dd00`, called by the Parts drop, was already registered as foundation window node115-w20-unattributed-a-174dd00. It is not claimed.

Reproduce
---------

    python3 research/work-items/RE-011-i3922-forwarder-response-drops/verify.py
    python3 research/work-items/RE-011-i3922-forwarder-response-drops/verify.py --rebuild
    python3 research/work-items/RE-011-i3922-forwarder-response-drops/variants.py

- The first command is the self-test. It needs only the binary.
- `--rebuild` and variants.py also need rustc 1.95.0 and the locked crates.

verify.py takes each body from the codegen unit that defines the window anchor: drop_174d300, drop_174eff0 for the Request and Parts windows, or drop_174d2a0 for the to_bytes future. If that unit has no copy, all copies must be identical.

The self-test checks the following for every window:

- the binary SHA-256;
- the source and target SHA-256;
- relocation-qualified equality;
- the direct callers;
- a flipped-byte negative and an unmasked negative, which must both be rejected.

It also checks 2 caller-chain anchors.

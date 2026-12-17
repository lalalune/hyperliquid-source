RE-011-i3922-forwarder-response-drops
=====================================

Refs #3922 (evm-rpc identity gate). New code is MIT.

Result
------

A clean-room rebuild matches 8 node #115 .eh_frame FDEs up to relocations: 1,182 B in total. All 8 are reached from the evm-rpc write-forwarder poll body FDE `0x17480e0..0x174bd5e`, which earlier evm-rpc packets already attributed. The build uses rustc 1.95.0, ThinLTO, codegen-units 256, hyper 1.6.0 (http1 + http2), h2 0.4.21, http 1.5.0, bytes 1.11.1 and tikv-jemallocator 0.6.0.

- Raw-equal: 987 B.
- In relocation slots: 204 B (51 slots).
- Non-relocation differences: 0.

| window | B | raw-equal | function | direct callers |
| --- | ---: | ---: | --- | --- |
| `0x174d300..0x174d3c9` | 201 | 179 | `drop_in_place::<Result<Response<Incoming>, hyper::Error>>` | `0x174b581` (forwarder) |
| `0x174f040..0x174f0c0` | 128 | 89 | `drop_in_place::<http::Response<hyper::body::Incoming>>` | `0x174a97f`, `0x174b106`, `0x174bb7f` (forwarder), tail jmp `0x174d37d` |
| `0x174f360..0x174f41b` | 187 | 172 | `drop_in_place::<futures_channel::oneshot::Receiver<http::HeaderMap>>` | `0x174e319` in `0x174e090` (Incoming drop) |
| `0x174d520..0x174d57a` | 90 | 70 | `drop_in_place::<futures_channel::mpsc::Receiver<Result<Bytes, hyper::Error>>>` | `0x174e2c3` in `0x174e090` |
| `0x174e620..0x174e66b` | 75 | 59 | `drop_in_place::<http::Extensions>` | `0x174f09b` (landing pad of `0x174f040`), `0x174deb1` |
| `0x174e5d0..0x174e61b` | 75 | 59 | `drop_in_place::<http::Extensions>` (second identical copy) | `0x174ec70` in `0x174ec20` |
| `0x174e670..0x174e7ae` | 318 | 279 | `drop_in_place::<http::HeaderMap>` | `0x174f048` (in `0x174f040`), `0x174de47`, `0x174dea5` |
| `0x174def0..0x174df5c` | 108 | 80 | `drop_in_place::<h2::share::RecvStream>` | `0x174e0ec`, `0x174e291` in `0x174e090` |

None of these extents were registered in research/byte-windows* before this packet (checked against every shard). This is dependency-type drop glue instantiated in the evm-rpc codegen unit. It is credited to evm-rpc under the same convention as RE-011-i3922-evm-rpc-result-and-pair-drops-115, which registered `Result<Bytes, serde_json::Error>` drops.

Observations (binary)
---------------------

- 0x174d300:
  - `cmp dword [rdi], 3` is the Err niche.
  - hyper::Error is a `Box<ErrorImpl>` of 0x18 B.
  - The Ok arm tail-jumps to 0x174f040.
- 0x174f040:
  - It calls the outlined HeaderMap drop 0x174e670, which is in this packet.
  - It drops `Extensions` inline, using the hashbrown RawTable drop at 0x16d4db0 and a 0x20 B box free.
  - It tail-jumps to `drop_in_place::<Incoming>` (0x174e090).
- verify.py also checks 4 caller-chain anchors: `0x174f07a -> 0x174e090`, `0x174d4f7 / 0x174d506 -> 0x174ec20` and `0x174b962 -> 0x174de10`.

Rebuild facts (from offline.log, variants.py)
---------------------------------------------

- final: 8/8 windows qualified.
- bytes_1_12_2 (bytes 1.12.2 instead of the census pin 1.11.1): the HeaderMap drop becomes 315 B (a register-allocation change in the bucket loop). The other 7 still qualify.
- default_cgus (no `codegen-units = 256`): only 0x174f360 and 0x174def0 still qualify. The other inlining decisions change.
- no_headermap_users (drops the two `HeaderMap` drop users): 0x174f040 grows to 396 B because the HeaderMap drop is inlined. The other 7 still qualify.
- no_extra_users (drops all four extra users): 0x174d300 grows to 556 B and the outlined Response drop disappears.

Inferences
----------

- In node #115 the forwarder codegen unit has several users of the Response and HeaderMap drops. That keeps them outlined.
- The harness reproduces this condition with four small extra drop users. It does not claim to be the original source layout.

Unknowns / not matched here
---------------------------

- `0x174e090` (Incoming drop) is also in the chain, but this harness does not reproduce it. It is not claimed.
- The forwarder source that produces the `Result` (probably the hyper client request future) is not proven.

Reproduce
---------

    python3 research/work-items/RE-011-i3922-forwarder-response-drops/verify.py
    python3 research/work-items/RE-011-i3922-forwarder-response-drops/verify.py --rebuild
    python3 research/work-items/RE-011-i3922-forwarder-response-drops/variants.py

- The first command is the self-test. It needs only the binary.
- `--rebuild` and variants.py also need rustc 1.95.0 and the locked crates.

verify.py takes each body from the codegen unit that defines drop_174d300. If that unit has no copy, all copies must be identical.

The self-test checks the following for every window:

- the binary SHA-256;
- the source and target SHA-256;
- relocation-qualified equality;
- the direct callers;
- a flipped-byte negative and an unmasked negative, which must both be rejected.

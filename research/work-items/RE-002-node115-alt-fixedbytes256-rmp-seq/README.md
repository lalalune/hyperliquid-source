# RE-002 vendored: `FixedBytes<256>` and `FixedBytes<20>` MessagePack `visit_seq` (node #115 `0x3d44200`, `0x3d45d80`)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Nothing from the node is executed. Ranges are linked VAs with exclusive ends.

Status: **two windows, relocation-qualified matches.** `0x3d44200..0x3d44582` (898 bytes, complete `.eh_frame` FDE) equals
the harness object body in 858/858 bytes outside 10 four-byte relocation fields (863/898 raw); `0x3d45d80..0x3d46096` (790 bytes, N = 20) equals it in 754/754 bytes outside 9 fields (759/790 raw).
Upstream-shaped code:
both tagged `dependency: vendored-crates`, component `foundation` (the same tags as its registered N = 32 twin `0x3d44cc0`).
Not first-party credit for any component. Both functions were on the risk part list `risk-p02` by address proximity only;
the owner table gives `lead crate:rmp_serde` (each has one caller, an rmp_serde `any_inner`).

N = 20 (`0x3d45d80`) is the same visitor for 20 elements (`cmp r12, 0x14`, length error 0x15), called at `0x316a646`
inside the registered any_inner `0x316a490..0x316ac97`, with its own length-error closure `0x3d46d90` and no `memcpy`
(9 relocation fields). The observations below are written for N = 256; N = 20 has the same calls, jump table shape
(7 entries) and error descriptor.

## What it is (observations)

* The only caller is the direct call at `0x319c00b` inside `0x319be40..0x319c66a`, the registered
  `rmp_serde ... any_inner::<... FixedBytes<_> ... FixedVisitor>` (2,090 bytes).
* The body zeroes a 256-byte buffer, reads up to 256 elements (`cmp r12, 0x100`) through the u8 reader
  `rmp_serde::decode::any_num::<ReadRefReader<[u8]>, u8 PrimitiveVisitor>` at `0x14bae70` (called through GOT slot
  `0x64dfea8`), then probes one more element and, if one is there, calls the length-error closure `0x3d470d0` with
  0x101 = N + 1. A discarded error from that probe is dropped inline: a 7-entry jump table at `0x7bc960`, the io error
  through `drop_in_place::<std::io::Error>` `0x3d57fc0` by pointer, strings freed with `_rjem_sdallocx`.
* Both end-of-input paths reference the 24-byte `io::Error` simple-message descriptor at `0x64622f0`
  ("failed to fill whole buffer", length 27, kind byte 0x25).
* The alloy-primitives 1.7.3 instance of the same visitor (`0x26954e0`, 794 bytes, registered by
  RE-002-node115-deps-wave-alloy-serde) differs: it passes the discarded error by value. This copy is the node own
  `FixedBytes` serde code (the caller names `alt_evm_primitives::FixedBytes`), compiled like the `AlloyFixedBytes`
  visitor of RE-008-fam-a-order-decoders `state/l/src/spot_evm.rs`, whose N = 32 body is `0x3d44cc0`.

## Source and build devices (harness/)

`harness/src/main.rs` copies `AlloyFixedBytes` and its `Deserialize` impl (visitor with `len_error`, the
`exactly {N} bytes` message and the trailing-element probe) from RE-008 `state/l/src/spot_evm.rs` and decodes
`AlloyFixedBytes<32>`, `AlloyFixedBytes<20>` and `AlloyFixedBytes<256>` with `rmp_serde::from_slice`. Crate versions, lockfile and patch
paths are those of the RE-008 state harness (rmp-serde 1.3.0, rmp 0.8.14, serde 1.0.229, jemalloc shim). Two devices,
which are build settings and not claims about the node crate layout:

* `harness/src/lib.rs` instantiates the u8 reader in the library target (the RE-005-array-reader-4e31e50 device), so
  the visitor calls it through the GOT as the node does. Without it the call is direct and the body is 780 bytes.
* `main` takes the address of `drop_in_place::<std::io::Error>` (the RE-002-node115-vendored-p16-fixedbytes-seq
  device). Without it LLVM promoted the argument and the body is 794 bytes, the size of the alloy-crate instance.

Exploratory builds before these devices (not logged): 780/660 bytes for N = 256/32 without devices, 794/670 with the
library only. The same harness also gives the N = 32 body of `0x3d44cc0` (778 bytes, already registered by
RE-009-node115-live-state-restore, not registered again here).

## Comparison

`verify.py` builds `harness/` twice from clean (`cargo +1.95.0 build --release --offline --locked`,
`CARGO_INCREMENTAL=0`, `RUSTFLAGS=-Csymbol-mangling-version=v0 -Csave-temps`, ThinLTO, 16 codegen units), requires
equal bodies and relocation lists, takes the v0-named `FixedVisitor<256>::visit_seq` and `FixedVisitor<20>::visit_seq` from the optimized object and
resolves each relocation field in #115 (N = 256 shown; N = 20 has one call to its closure `0x3d46d90` per site and
no `memcpy` field):

| fields | source | #115 destination |
| --- | --- | --- |
| 2 GOTPCREL | `any_num::<.., u8 PrimitiveVisitor>` | GOT `0x64dfea8`, RELATIVE `0x14bae70` (FDE start) |
| 2 PLT32 | `len_error` closure | `0x3d470d0..0x3d47178` |
| 1 PLT32 | `drop_in_place::<std::io::Error>` | `0x3d57fc0..0x3d58091` |
| 1 GOTPCREL | `_rjem_sdallocx` | GOT `0x64df4a0`, RELATIVE `0x635de30` |
| 1 GOTPCREL | `memcpy` | GOT `0x64df508`, GLOB_DAT `memcpy` |
| 1 PC32 | jump table | `0x7bc960`: all 7 entries reach the same function offsets as the object table |
| 2 PC32 | io error descriptor | `0x64622f0`: equal bytes after the pointer; the pointer (RELATIVE) reaches the same 27-byte string |

Ten tamper controls per function are rejected (flipped code and target bytes, short body, a missing relocation, another callee or
GOT symbol, a changed jump-table entry, a changed descriptor length, an N + 1 loop bound).
[offline.log](offline.log) is the raw output of `verify.py`; `records.json` holds the bindings, the object data behind
the data relocations and the differing offsets; `bodies.bin` holds the two object bodies (N = 256 at 0, N = 20 at 898).
`tests/test_alt_fixedbytes256_rmp_seq_115.py` rechecks the committed bodies and records against #115 without building.

## Limits

The callers, the u8 reader and the closures are outside these windows. No gate change. MIT licensed.

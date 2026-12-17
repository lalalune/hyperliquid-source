# RE-005-node115-serialization-box-record3-decode: 0x4e05c10 (456 B) decode of a `Box<[Record; 3]>`, relocation-qualified without placed operands (already registered)

- Component: `serialization` (#3929). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed)
- Toolchain: `cargo +1.95.0 build --release --offline` on `harness/` (opt-level 3, lto thin, overflow-checks, codegen-units 16, tikv-jemallocator 0.6.0), `RUSTFLAGS=-Csave-temps -Csymbol-mangling-version=v0`. No `-Z` or comparison flags.
- Claim status: observation. One complete `.eh_frame` FDE reproduces at relocation-qualified compiled-byte identity. The window is **already registered**, as `node115-fp-i3907-ser-decode-box-arr3-struct2064-4e05c10` (integrated by ea902368d3 from `RE-005-i3907-serialization-drops-and-decoders-wave2`, with relocation operands placed from #115 destinations, 456/456 raw-equal). This packet registers nothing and credits no bytes. It is an independent rebuild of the same function that writes no target bytes into the body: the unlinked compiled body is used with its relocations recorded (423/456 raw-equal). That bears on the placed-operand policy review.

## Observations (from `offline.log`)

- `0x4e05c10..0x4e05dd8` (456 B, exact FDE extent): the compiled `decode_records3::<DecoderImpl<SliceReader, Configuration>>` is 456 B. All 420 non-relocation bytes are equal, and 423/456 bytes are raw-equal unlinked. It has 9 relocation fields (36 B).
- Relocation destinations, resolved by `destinations.py`:
  - The three PLT32 calls to the `Record` decoder land on `0x5968840`. That address is registered as `node115-fp-re005-u8x2048-usize-pair-5968840`, the decoder of a record with `[u8; 2048]` at +0 and two `usize` at +0x800/+0x808 (0x810 B). The harness `Record` has that layout. Its body here is a stand-in, since the call is outside the window.
  - Four GOTPCREL `memcpy` loads go to slot `0x64df508` (GLOB_DAT `memcpy`).
  - `_rjem_malloc` goes to slot `0x64df480`, a RELATIVE pointer to `0x6355830` (`node115-native-w3-tls-0315`, tikv-jemalloc-sys `_rjem_malloc`).
  - `handle_alloc_error` goes to slot `0x64df490`, a RELATIVE pointer to `0x141e251` (`node115-reserve-failure-141e251`, `alloc::alloc::handle_alloc_error`).
  - Every destination agrees with the symbol of the compiled relocation.
- Twins: `twins.py` scans all 135,313 FDEs. Only `0x4e05c10` has these bytes outside the relocation fields.
- Overlap: `python3 tools/byte_window_overlaps.py` prints nothing. The registry holds only the wave2 window at this extent, with the same `target_body_sha256` as `records.json`.
- Negatives (`rebuild.py --negative`, logged): `codegen-units=1` gives 420 B. Writing the array literal inside `Records3::decode` (instead of calling `arr::decode_arr3`) gives 443 B. Neither reproduces the window.

## Source shape (what the bytes support)

- The function decodes three records in sequence. Each `Err` (dword tag 1 of `Result<Record, DecodeError>`) returns the 32-byte `DecodeError` through one shared exit. The records are then moved into a contiguous 0x1830-byte array, which is boxed (`malloc(0x1830)` + `memcpy`). `Ok` is written as byte `0x12` at +0 with the box pointer at +8. `0x12` is the first free niche of the 18-variant fork `DecodeError`.
- Reproducing source: `arr::decode_arr3` returns `Result<[Record; 3], DecodeError>` from an array literal of three `?` decodes. `Records3::decode` does `let t = decode_arr3(d)?; Ok(Records3(Box::new(t)))`, which is bincode's `Box<T>` decode shape. The window is the out-of-line `decode_records3` that inlines both. The array decode must live in a module other than the `Box` decode. This is the same CGU and module-placement effect seen in the peer-entry and size-record packets.
- Scratch attempts (not logged, not claimed): the bincode 2.0.1 `collect_into_array` array decode, let-bound fields, and an `#[inline]`/`#[inline(always)]` `decode_arr3` in the same module all differed.

## Inference and unknowns

- Inference: in the node this is most likely `<Box<[T; 3]> as Decode>::decode`, reached from the GreetingHash decoder `0x582b520` (unregistered). The caller is not part of this packet.
- Unknown: the real names of `Record` and of the enclosing type, and whether the node's fork spells the array decode as a literal or a fixed-size helper. The harness reproduces bytes, not spelling.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-serialization-box-record3-decode/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-serialization-box-record3-decode/rebuild.py --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-serialization-box-record3-decode/rebuild.py --negative
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-serialization-box-record3-decode/destinations.py
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-serialization-box-record3-decode/twins.py
python3 -m unittest tests/test_serialization_box_record3_decode_115.py
```

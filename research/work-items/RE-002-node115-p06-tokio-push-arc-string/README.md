# RE-002 · Tokio MPSC list::Tx::push for a 24-byte Arc<String> payload (0x581aab0): partial, unmatched same-extent candidate

- Component: foundation; dependency: vendored-crates (tokio 1.53.1). Issue: #11389 (vendored-crates part p20 list, taken by p06).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Claim status: observation for bytes, the FDE extent, relocation destinations and the GOT slot; inference for the payload type.
- Static analysis only. The node is not run; the probe is built, not run.

## Result

The complete FDE `0x581aab0..0x581aca9` (505 bytes) has the same length as the `tokio::sync::mpsc::list::Tx<T>::push`
that rustc 1.95.0 emits for [probe](probe/) (cargo release, ThinLTO, 16 codegen units, overflow checks, tikv-jemallocator 0.6.0).
465 of the 477 bytes outside the 7 relocation fields are equal (472 of 505 raw-equal bytes). The 12 other bytes are one
instruction placed differently: the node loads the last 8 bytes of the value (`mov rcx, [rsi+0x10]`) and stores them before it
loads the first 16 (`movups xmm0, [rsi]` at 0x581ac3b); the rebuild loads the 16 bytes first. This is therefore **not a match**
and is registered as an `unmatched same-extent candidate`. Numbers: [records.json](records.json); raw run: [offline.log](offline.log).
All 7 relocation fields decode in the node to the expected destinations (malloc, handle_alloc_error, the tokio Location,
panic_const_add_overflow, Arc<String>::drop_slow, _Unwind_Resume, panic_in_cleanup); see `links` in records.json.

## What the code shows

- Block size 0x320 (32 slots of 24 bytes, header at +0x300): the payload `T` is 24 bytes.
- The landing pad drops the payload: `lock dec [Arc]` and a GOT call through slot 0x64e4cb8, whose `R_X86_64_RELATIVE` value is
  0x5a8e7c0, the registered `Arc<String>::drop_slow` (frees a 0x28-byte ArcInner holding a String). So the first word of `T`
  is an `Arc<String>`. Because `drop_slow` is not known to be nounwind, a `panic_in_cleanup` pad follows `_Unwind_Resume`.
- The two callers (0x57e7a29, 0x57e7dd2, first-party channel code that looks up a 20-byte key with memcmp, then takes a bounded
  semaphore permit) build the value as qword +0, qword +8, dword +0x10. The probe uses `{Arc<String>, u64, u32}`; the real field
  names and types are unknown.
- To get the GOT call and the cleanup pad, the payload types live in a separate crate (`probe/msg`); with the type in the binary
  crate, `drop_slow` is called directly and the body is 498 bytes. With only one payload type, push is inlined into its caller.
  (Both are scratch observations from this run, not reproduced by record.py.)

## Negative results

- record.py: 14 payload layouts of the same size (plain, repr(C), nested tuple, u16 pair, f32, three u32, Duration, Instant, char,
  NonZeroU32, Cell<u32>, AtomicU32, Cell<u64>, one-variant enum) all give one byte string with the same 12 differing bytes.
- Scratch builds (not committed) with 1, 64 and 256 codegen units gave the same placement.

## Reproduce

    python3 research/work-items/RE-002-node115-p06-tokio-push-arc-string/record.py --out "$TMPDIR/push"

The script checks the node SHA-256, the FDE (readelf) and the GOT slot, builds the probe offline from the committed Cargo.lock, and
requires that bodies.bin and records.json are reproduced byte for byte.

## Next step

Find the source change that moves the 8-byte tail load ahead of the 16-byte head load (for example a payload whose last field is
stored separately, or a different caller-side move into `send`).

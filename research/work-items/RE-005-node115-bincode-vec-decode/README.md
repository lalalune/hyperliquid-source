# RE-005: node #115 bincode-fork `Vec<T>` decoder bodies

- Component ID: `serialization` (acceptance issue #3907; the `identity` gate stays open)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: based on `origin/main` `1e6ad02fc`
- Claim status: observation (compiled-byte comparison) with the inferences listed below
- Scope included: the length-prefixed `Vec<T>` decoder of `z_forks/bincode-fork` for
  six element layouts without drop glue (15 FDEs), and three further copies of
  `<u8 as Decode>::decode`. Scope excluded: the element decoders passed in the third
  argument, vector decoders whose elements own heap data, map and set codecs, and
  every caller.

## Reproduce

Run from the repository root with Python 3 and, for the rebuild, rustc 1.95.0 plus a
`tikv-jemallocator 0.6.0` rlib (`build.sh` names the defaults). Nothing executes the
captured binary.

```sh
d=research/work-items/RE-005-node115-bincode-vec-decode
python3 -B $d/verify.py              # committed bodies against the pinned binary
python3 -B $d/verify.py --rebuild    # two fresh builds must equal the committed bodies
python3 -m pytest -q tests/test_bincode_vec_decode_115.py
cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-bincode-container-codec/Cargo.toml
(cd $d && sha256sum -c MANIFEST.sha256)
```

## Evidence

Addresses are virtual addresses in `.text`; every window is one complete `.eh_frame`
FDE. The earlier [cross-CGU packet](../RE-005-node115-bincode-fork-cross-cgu-identity/README.md)
listed 25 FDEs that load the panic location `z_forks/bincode-fork/src/de/decoder.rs:93:13`
and left them unattributed as caller composites. Fifteen of them have one shape:

| Step | #115 instructions (0x232c3c0) | Meaning |
| --- | --- | --- |
| Length | `call 0x2cd7ac0`, tag `0x12` is success | `u64` varint prefix; errors returned unchanged |
| Charge | `cmpq $0,(%r15)`; `shr $0x3b`; `shl $5`; `add 0x20(%r15)`; `jb`; load limit; store; `cmp` | with a limit: `len * size_of::<T>()` checked, added to `bytes_read`, stored, then compared; overflow gives `LimitExceeded` (tag 2) without a store |
| Reserve | `cmp $0x8000,%rbp`; `cmovb`; `_rjem_malloc` | capacity `min(len, 0x100000 / size_of::<T>())` |
| Element | `add $-0x20` with a checked borrow, `call *%r14` | refund one element, call the element decoder received in `%rdx` |
| Push | reload length and pointer from the stack, `grow_one` through a GOT slot | `Vec::push` |
| Failure | copy the 32-byte error, `_rjem_sdallocx` | first element error returned, buffer freed |

The bound constant differs per body and always equals `0x100000 / size`:
`0x8000` (32), `0xaaaa` (24), `0x38e3` (72), `0x2aaa` (96), `0x2762` (104).
`records.json` keeps, for each relocated field, the resolved destination. All 105
call and GOT destinations of the six named roles are registered windows whose labels
name the same function (`<u64 as Decode>::decode` of the same code region,
`_rjem_malloc`, `_rjem_sdallocx`, `RawVec::grow_one`, `raw_vec::handle_error`,
`panic_const_sub_overflow`), and the PC-relative `lea` resolves to the location above.

The three `<u8 as Decode>::decode` copies at `0x232b1b0`, `0x4e04fc0` and `0x5b56950`
are byte-identical to the registered copy at `0x2cd7960` and have no relocated field.

## Implementation and comparison

Rust: [`src/node115-bincode-container-codec`](../../../src/node115-bincode-container-codec/README.md),
`#![forbid(unsafe_code)]`, no dependencies. `decode_vec_with`, `claim_container_read`,
`unclaim_bytes_read` and `MAX_PREALLOCATION_BYTES` are new. The scalar part of the crate
is the repository's earlier MIT reconstruction, kept verbatim.

Build ([build.sh](build.sh)): rustc 1.95.0, `-Copt-level=3 -Coverflow-checks=yes`,
library crates with `-Clinker-plugin-lto`, the harness binary with `-Clto=thin`, and
`tikv-jemallocator 0.6.0` as global allocator. [harness/main.rs](harness/main.rs)
instantiates the decoder for six element layouts; [harness/elems.rs](harness/elems.rs)
is a separate crate that instantiates `RawVec::<T>::grow_one` for the same layouts.
That second crate is required: `grow_one` is `#[inline(never)]`, rustc shares such
instances across crates, and #115 reaches it through a GOT slot. With the instance in
the same module the compiler keeps the vector fields in registers and the body differs.

[verify.py](verify.py) compares unmodified object text with the target using
`tools/byte_progress.compare`; the only mask is the four-byte field of each recorded
relocation (PLT32, PC32, GOTPCREL). Two fresh builds gave identical files.

| Element layout | Windows | Bytes each | Raw-equal each |
| --- | ---: | ---: | ---: |
| 32 bytes, align 1, byte-tagged result | 0x232c3c0, 0x5824340 | 555 | 520, 527 |
| 32 bytes, align 8 | 0x232cb60, 0x232d520 | 547 | 512 |
| 24 bytes, align 8, result in the error-tag niche | 0x232cd90, 0x58251a0 | 578 | 543, 550 |
| 72 bytes, align 8 | 0x232cfe0 | 642 | 607 |
| 96 bytes, align 8 | 0x232be90, 0x232c5f0, 0x232d270, 0x5825bb0, 0x5825e60, 0x5826110 | 687 | 652 or 659 |
| 104 bytes, align 8 | 0x232c8a0, 0x58258f0 | 693 | 658, 665 |
| `u8` scalar | 0x232b1b0, 0x4e04fc0, 0x5b56950 | 89 | 89 |

Controls, per window: a one-byte change outside the relocation fields and a truncated
body are rejected; the test also checks that no rebuilt instance qualifies for a window
of another layout. The Rust tests cover the charge order, both overflow cases, the
reservation bound, the missing-limit path, error propagation and the refund panic.

Negative results kept from the work:

- A single `if let Some(limit)` around the charge compiles to `cmpl $1,(%r15); jne`
  where #115 has `cmpq $0,(%r15); je` (three bytes, offsets 47, 50, 51 in the 32-byte
  body). Calling `claim_bytes_read` from inside an `is_some()` guard moves the limit
  load after the store. The committed form is the one that equals the target.
- Built without the upstream `grow_one` instance the 32-byte body is 554 bytes, not 555.
- `encode_u8_array::<20>` for the vector writer does not reproduce `0x2787fd0` in this
  harness (102 against 118 bytes: the growth call is specialised here). Not registered.

## Results and limitations

18 complete FDEs, 9,777 bytes: 9,294 raw-equal; the 483 differing bytes all lie inside the 540 relocation-field bytes, 0
differences elsewhere; 3 windows are raw-equal. No progress gate is requested.

Inferences, not observations: the function name, the `fn` pointer parameter (the
target only shows an indirect call through the third argument) and the element types.
The harness uses `[u8; 32]` and `[u64; N]` as stand-ins with the observed size,
alignment and result layout; the original element types are not identified by this
packet, and elements with the same layout produce the same body. The windows are
attributed to `serialization` because the body is the fork's generic container code;
its element decoders belong to their callers.

Remaining decoders with the same panic location: `0x232c140`, `0x5825670` (32-byte
elements owning heap data), `0x5824c60` (8-byte reference-counted elements),
`0x5824840`, `0x232dd30` (40 bytes), `0x5824f20`, `0x232dae0` (16 bytes), `0x5824570`
(400 bytes), `0x58253f0` (72 bytes, element decoder inlined) and `0x232b4e0`.
Next question: which drop glue do the 32-byte owning elements at `0x232c140` carry.

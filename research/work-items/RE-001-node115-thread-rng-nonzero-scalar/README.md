# RE-001: the #115 scalar draw 0x273fe80 is a relocation-qualified rustc 1.95.0 rebuild of elliptic-curve 0.13.8 `NonZeroScalar::<k256::Secp256k1>::random::<ThreadRng>`

- Component ID: foundation (issue #3906, RNG callers); registered as a
  `vendored-crates` dependency window
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `9ec5f3d02e`
- Claim status: observation for the bytes. The complete FDE
  `0x273fe80..0x27400ae` (558 bytes) equals a clean-room rebuild in all 514
  non-relocation bytes. Its 11 relocation fields resolve to the expected #115
  destinations. The k256, elliptic-curve and subtle versions are inference
  (see Results and limitations).
- Scope included and excluded: this one FDE. It is the only function that
  the [site census](../RE-001-node115-thread-rng-site-census/README.md)
  lists as dereferencing the thread_rng handle pointer (`0x273fe93 mov rbp,
  qword ptr [rsi]`) and that had no registered window. #115 reaches it only
  through the direct call at `0x2e226b7` in FDE `0x2e22690` (`records.json`
  `reach`). Excluded: that 1,744-byte caller, which has no window, and the
  census's other unregistered FDEs `0x2ae41e0`, `0x2cc1120` and `0x2cde430`.

## Reproduce

From the repository root, with rustc 1.95.0 (`59807616e`, LLVM 22.1.2), the
pinned artifact, Python 3.12 and Capstone 5.0.7:

```sh
python3 -B research/work-items/RE-001-node115-thread-rng-nonzero-scalar/verify.py
```

This offline check re-reads the target FDE and compares it with
[rebuilt.bin](rebuilt.bin) under the 11 recorded relocation fields. It
re-derives every binding, the caller and the nine controls and requires
[records.json](records.json) to match. To rebuild:

```sh
export CARGO_TARGET_DIR=$PWD/work/nonzero-scalar/deps
cargo +1.95.0 build --release --locked --offline -j4 \
  --manifest-path research/work-items/RE-001-node115-thread-rng-nonzero-scalar/Cargo.toml
bash research/work-items/RE-001-node115-thread-rng-nonzero-scalar/build.sh work/nonzero-scalar/out "$CARGO_TARGET_DIR/release/deps"
python3 -B research/work-items/RE-001-node115-thread-rng-nonzero-scalar/verify.py --objects work/nonzero-scalar/out
```

The offline build needs the locked crates in the cargo cache
(`cargo +1.95.0 fetch --locked` with the same manifest, once).
[Cargo.toml](Cargo.toml) and [Cargo.lock](Cargo.lock) only build the
dependencies (k256 0.13.4, elliptic-curve 0.13.8, ecdsa 0.16.9,
crypto-bigint 0.5.5, subtle 2.6.1, rand 0.8.5, rand_core 0.6.4,
rand_chacha 0.3.1);
[deps.rs](deps.rs) is never run. [build.sh](build.sh) is the draw packet's
profile with 16 codegen units for the probe crate: it compiles
[nonzero.rs](nonzero.rs) as an rlib with `-C codegen-units=16
-C relocation-model=pie`, then links [main.rs](main.rs) with
`-C lto=thin -C relocation-model=pie` and `-C save-temps`. `--objects`
extracts the instance from the post-ThinLTO object and requires the
committed bytes, relocation list, counter definition and both panic
Locations. `--objects OUT --variant` compares a build control without
requiring `records.json`. The captured node is never executed.

## Evidence

Target observations (Capstone over the pinned bytes):
- Arguments: RDI = output (kept at `[rsp + 8]`), RSI = `&mut ThreadRng`
  (`0x273fe93` loads the Rc box into RBP). The cursor is `[box + 0x110]`,
  the 64 result words start at `box + 0x10`.
- A 32-byte buffer at `[rsp + 0x10]` is zeroed and filled by the inlined
  `BlockRng::fill_bytes`. When the cursor reaches 64 (`0x273fec3 cmp r12,
  0x40`), the refill tests `[box + 0x158] <= 0` and the fork counter
  `0x64fff30` against `[box + 0x160]`. It then calls `reseed_and_generate`
  (slot `0x64e0988`) or subtracts `0x100` and calls `refill_wide` (slot
  `0x64e0980`, `ESI = 6`, ChaCha12) on `box + 0x120`, and resets the cursor.
- Each chunk is rand_core 0.6.4 `fill_via_chunks`: `min(32 - filled,
  4 * (64 - cursor))` bytes and `(bytes + 3) / 4` words, two
  `slice_index_fail` checks (slot `0x64df570`) with Locations `0x64bd830`
  and `0x64bd818`, then `memcpy` through GLOB_DAT slot `0x64df508`.
- The four big-endian words are byte-swapped and a carry chain adds the
  negated secp256k1 order: `0x402da1732fc9bebf`, `0x4551231950b75fc5`, 2
  and 1 (the two's complements of `0xbfd25e8cd0364141`,
  `0xbaaedce6af48a03b`, `0xfffffffffffffffe` and `0xffffffffffffffff`). The
  carry goes through `subtle::black_box` (slot `0x64e0bb0`). A value of n or
  more refills the same buffer (`0x2740029 jne 0x273feb0`).
- A zero value is tested with `or` of the four words, `sete` and two
  `black_box` calls. Zero restarts with a cleared buffer (`0x274005a jne
  0x273fea4`). Otherwise the words are stored least significant first at
  `[rdi]`, `+8`, `+0x10` and `+0x18`.

This is k256 `Scalar::random` (rejection sampling through `from_repr`)
inside elliptic-curve `NonZeroScalar::random` (rejection of zero), with the
rand 0.8.5 `ThreadRng` block generator inlined.

Comparison ([records.json](records.json) `records[0]`): 558/558 bytes,
515 raw-equal, 44 relocation bytes in 11 fields, and 514/514
non-relocation bytes equal (`byte_progress.compare`, relocation-qualified).
Each field is resolved in the #115 bytes:

| Offset | Type | Rebuilt symbol | #115 destination |
| ---: | --- | --- | --- |
| 76 | PC32 | `RESEEDING_RNG_FORK_COUNTER` (8-byte `.bss`) | `0x64fff30`, a zero `.bss` word |
| 131 | GOTPCREL | `rand_chacha::guts::refill_wide` | slot `0x64e0980 -> 0x5bba800` |
| 156 | GOTPCREL | `ReseedingCore::reseed_and_generate` | slot `0x64e0988 -> 0x5bb9850` |
| 253 | GOTPCREL | `memcpy` | slot `0x64df508`, GLOB_DAT of the undefined dynamic symbol `memcpy` |
| 419, 452, 465 | GOTPCREL | `subtle::black_box` | slot `0x64e0bb0 -> 0x168be60` |
| 522 | PC32 | rand_core Location object | `0x64bd830` = `rand_core-0.6.4/src/impls.rs:92:64` in both |
| 533, 554 | GOTPCREL | `core::slice::index::slice_index_fail` | slot `0x64df570 -> 0x16817e0` |
| 540 | PC32 | rand_core Location object | `0x64bd818` = `rand_core-0.6.4/src/impls.rs:92:79` in both |

Each Location field is bound by its own record: the rebuilt object's
Location (decoded from the rand_core object that defines it) selects the
#115 record, and the record at the resolved address must decode to the same
file, line and column. The functions behind the slots are cross-checked
against registry windows that already cover them: `node115-vendor-5bba800`,
`node115-zforks-w3-vendored-crates-5bb9850`, `node115-choice-168be60`
(subtle 2.6.1 `black_box`) and `node115-std-16817e0`.

Controls (all rejected by `verify.py`, recorded in `records.json`):
- one immediate changed in the target (`cmp r12, 0x40 -> 0x3f`;
  `mov esi, 6 -> 4`; the low byte of `0x402da1732fc9bebf`) or in the
  rebuild (`mov esi, 6 -> 7`);
- the fork-counter field moved by 8;
- the `memcpy` call pointed at the next GOT slot;
- the first `black_box` call pointed at the next GOT slot;
- the first Location field pointed at the other record (`impls.rs:92:79`);
- the `memcpy` relocation dropped from the list.

Build controls ([validation.txt](validation.txt)): two clean builds give
the same records. `-C relocation-model=pic`,
[variant_wrapper.rs](variant_wrapper.rs) (the draw called through a
forwarding wrapper) and [variant_signing.rs](variant_signing.rs) (ecdsa
`SigningKey::<Secp256k1>::random::<ThreadRng>`) all keep the draw out of
line with the same bytes and bindings. Two builds do not match:
- one codegen unit for the probe crate: the draw is 586 bytes (LLVM loads
  the `black_box` GOT entry once into a register);
- `variant_signing.rs` with one codegen unit: the draw is inlined into a
  2,321-byte `SigningKey::random`.

## Implementation and comparison

The probe ([nonzero.rs](nonzero.rs), MIT) takes the address of the generic
instance `NonZeroScalar::<Secp256k1>::random::<ThreadRng>` of the public
k256 and rand APIs, so it is compiled out of line as it is in #115. No
first-party code changes. The registry gains one window,
`node115-rand-thread-rng-nonzero-scalar-273fe80` (`foundation`, dependency
`vendored-crates`, 558 bytes, relocation-qualified, not raw-equal). It is
counted in #115 totals and the dependency table, not as reconstructed
first-party code.

## Results and limitations

- With this window, all seven FDEs that the site census lists as
  dereferencing the handle pointer have a registered window: `0x273fe80`,
  `0x2933eb0`, `0x57e91c0`, `0x5a8a1d0`, `0x5a8a350`, `0x5a8a610` and
  `0x5bb99c0`.
- Versions: the only vendored paths this function's data names are
  `rand_core-0.6.4` (both Locations). The binary contains no
  `<crate>-<x.y.z>` string for k256, elliptic-curve, subtle, crypto-bigint
  or ecdsa. The probe's versions are ones that the public Hyperliquid
  lockfiles under `upstream/` contain (block-importer, hyper-evm-sync and
  order_book_server each lock k256 0.13.4, elliptic-curve 0.13.8,
  crypto-bigint 0.5.5 and subtle 2.6.1). Other versions were not rebuilt.
- Sixteen codegen units for the probe crate is a build device, not a #115
  flag; the node's unit split is not established.
- The caller `0x2e22690` calls this draw first, passing its own RSI, and
  finally copies the 32 returned bytes to its output `[rdi]..[rdi + 0x20]`.
  In between it copies `0x98`-, `0x3c0`- and `0x780`-byte blocks with
  `memcpy` and calls `0x2f27c80`, `0x2f1f670`, `0x2f2c880` and `0x2f340b0`
  through GOT slots; the last one writes to `[rdi + 0x20]`. Its source is
  not established: ecdsa 0.16.9 `SigningKey::random` compiles to a 63-byte
  function (16 units) or a 2,321-byte one (one unit), neither of which is
  the 1,744-byte #115 caller.

Next question: which public k256/ecdsa function, in which inlining context,
gives the 1,744-byte caller `0x2e22690`?

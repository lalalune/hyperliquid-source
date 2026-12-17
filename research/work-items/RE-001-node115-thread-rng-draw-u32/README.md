# RE-001: the #115 thread_rng u32 draw 0x5a70e20 is a relocation-qualified rustc 1.95.0 rebuild of rand 0.8.5 `thread_rng().next_u32()`

- Component ID: foundation (issue #3906, RNG begin/refill caller boundary);
  registered as a `vendored-crates` dependency window
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `55cca7dae6`
- Claim status: observation. The complete FDE `0x5a70e20..0x5a70f2d`
  (269 bytes) equals a clean-room rebuild in all 217 non-relocation bytes. Its
  13 relocation fields resolve to the expected #115 destinations.
- Scope included and excluded: this one FDE, the
  [site census](../RE-001-node115-thread-rng-site-census/README.md)'s inline
  `next_u32` window. #115 reaches it only through RELATIVE slot `0x64e8730`,
  called once at `0x2e0ae1a` in FDE `0x2e098e0`. Excluded: the identity of
  that caller and of the crate that instantiates the draw, and the other
  eight inline draw sites.

## Reproduce

From the repository root, with rustc 1.95.0 (`59807616e`, LLVM 22.1.2), the
pinned artifact, Python 3.12 and Capstone 5.0.7:

```sh
python3 -B research/work-items/RE-001-node115-thread-rng-draw-u32/verify.py
```

This offline check re-reads the target FDE and compares it with
[rebuilt.bin](rebuilt.bin) under the 13 recorded relocation fields. It
re-derives every binding and the eight controls and requires
[records.json](records.json) to match. To rebuild:

```sh
export CARGO_TARGET_DIR=$PWD/work/draw-u32/deps
cargo +1.95.0 build --release --locked --offline -j2 \
  --manifest-path research/work-items/RE-001-node115-foundation-registration-retry/Cargo.toml
bash research/work-items/RE-001-node115-thread-rng-draw-u32/build.sh work/draw-u32/out "$CARGO_TARGET_DIR/release/deps"
python3 -B research/work-items/RE-001-node115-thread-rng-draw-u32/verify.py --objects work/draw-u32/out
```

The dependencies come from the registration-retry packet's committed
lockfile (rand 0.8.5, rand_core 0.6.4, rand_chacha 0.3.1). [build.sh](build.sh)
compiles [draw.rs](draw.rs) as an rlib with `-C codegen-units=1
-C relocation-model=pie`, then links [main.rs](main.rs) with
`-C lto=thin -C relocation-model=pie` and `-C save-temps`. `--objects`
extracts `draw::random_u32` from the post-ThinLTO object. It requires the
committed bytes, relocation list, TLS and counter definitions and panic
Location. The captured node is never executed.

## Evidence

Target observations (Capstone over the pinned bytes, unchanged from the
census): the body tests `fs:[-0x4a0] == 1` and loads the Rc box from
`fs:0 - 0x4a8`. It increments the strong count, draws one word at the cursor
`+0x110` with the refill/reseed branch, and drops the handle. On the cold
path it calls `0x5bb9340`, then panics through slot `0x64e09a8` with
Location `0x64bd6e0`.

Comparison ([records.json](records.json) `records[0]`): 269/269 bytes,
227 raw-equal, 52 relocation bytes in 13 fields, and 217/217 non-relocation
bytes equal (`byte_progress.compare`, relocation-qualified). Each field is
resolved in the #115 bytes:

| Offset | Type | Rebuilt symbol | #115 destination |
| ---: | --- | --- | --- |
| 8, 31, 199 | TPOFF32 (+8, 0, 0) | `THREAD_RNG_KEY` (16-byte `.tbss`) | `fs:-0x4a0`, `fs:-0x4a8`, `fs:-0x4a8` |
| 78 | PC32 | `RESEEDING_RNG_FORK_COUNTER` (8-byte `.bss`) | `0x64fff30`, a zero `.bss` word |
| 127 | GOTPCREL | `rand_chacha::guts::refill_wide` | slot `0x64e0980 -> 0x5bba800` |
| 138 | GOTPCREL | `ReseedingCore::reseed_and_generate` | slot `0x64e0988 -> 0x5bb9850` |
| 173, 251 | GOTPCREL | `Rc::drop_slow` | slot `0x64e09a0 -> 0x5bb99c0` |
| 206 | PLT32 | `thread_local::native::lazy::Storage::get_or_init_slow` | `0x5bb9340` |
| 222 | PC32 | std panic Location | `0x64bd6e0` = `library/std/src/thread/local.rs:479:25` in both |
| 228 | GOTPCREL | `std::thread::local::panic_access_error` | slot `0x64e09a8 -> 0x5c9d1c0` |
| 259 | PLT32 | `_Unwind_Resume` | `.plt` stub `0x63f0a50`, JUMP_SLOT `_Unwind_Resume` |
| 265 | GOTPCREL | `core::panicking::panic_in_cleanup` | slot `0x64df4c0 -> 0x1680cab` |

The functions behind the slots and the direct call are cross-checked against
registry windows that already cover them: `node115-vendor-5bba800`,
`node115-zforks-w3-vendored-crates-5bb9850`, `node115-rand-5bb99c0`,
`node115-w2-thinlto-5bb9340`, `node115-held-identity-5c9d1c0` and
`node115-std-1680cab`.

Controls (all rejected by `verify.py`, recorded in `records.json`):
- one immediate changed in the target (`mov esi, 6 -> 7`) or the rebuild
  (`cmp rax, 0x40 -> 0x3f`);
- the TLS field moved to `-0x4b0`;
- the fork-counter field moved by 8;
- the refill call pointed at the reseed slot;
- the lazy-init call moved by one byte;
- the Location field moved to the next record;
- the reseed relocation dropped from the list.

Build controls ([validation.txt](validation.txt)): two clean builds give the
same records. [variant_random.rs](variant_random.rs) (`rand::random()`) and
[variant_named.rs](variant_named.rs) (a named handle) give the same bytes, so
these three source forms cannot be told apart here. Three variants do not
match:
- 16 codegen units for the draw crate: 272 bytes, an extra
  `mov rax, r14` and the cursor in RCX;
- `-C relocation-model=pic`: 260 bytes, local-dynamic TLS relaxed by the
  linker;
- [variant_drop.rs](variant_drop.rs) (an explicit `drop(rng)`): 274 bytes,
  with the handle in a second stack slot.

## Implementation and comparison

The probe ([draw.rs](draw.rs), MIT) is a one-line clean-room function
against the public rand 0.8.5 API. No first-party code or
`node115-rng-buffer-selection` behaviour changes. The registry gains one
window, `node115-rand-thread-rng-u32-5a70e20` (`foundation`, dependency
`vendored-crates`, 269 bytes, relocation-qualified, not raw-equal). The
window is counted in #115 totals and the dependency table, not as
reconstructed first-party code.

## Results and limitations

- The match fixes the code, not its owner. The only reference is the slot
  call at `0x2e0ae1a` (`records.json` `reach`). The instantiating crate and
  the function's name are unknown, so the window is tagged as a dependency.
- The two profile settings that reproduce it (one codegen unit and a PIE
  module for the defining crate) are this build's, not proven #115 flags.
  `.text` holds 1,656 copies of the `mov rax, qword ptr fs:[0]` encoding, and
  only 18 of them sit in the padded local-dynamic form. These are byte
  counts, and they suggest that PIE-level modules are the norm. Codegen-unit
  choices per crate remain open.
- The rebuild uses rand 0.8.5. Other 0.8.x releases were not rebuilt in this
  profile, so the patch version is not pinned by this window.

Next question: do the other inline sites (`0x1562120` is already
registered; `0x2cad810`, `0x5646050`, `0x4e36fb0`, `0x4e37090`) match the same
one-unit PIE profile once their callers' source shapes are reconstructed?

# RE-004 #3908: complete rounded token ratio recovery

- Component: assets; node #115 Linux x86-64 only, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `d448906aa8ddf1433cf75a57e8d4757c278f0a54` (coordinator/w11).
- Scope: complete FDE `[0x4217e60,0x4217f8b)`, 299 bytes, ELF virtual addresses.
  New MIT Rust recovery; observations below are static, names/types inferred.
- New gap closed: a complete compiler-produced comparison and usable assets API.
  `risk-asset-decimal-scale-115` already supplied an instruction model; batch 18
  treated this function as a call boundary. Neither supplied this Rust recovery.
  JSON interval inspection found no registered overlapping window on the base.
  The empty catalogue seed list supplies no boundaries; actual FDEs are checked.
  No prior token-mulfloor work is repeated, no registry or gate changes requested.

## Reproduce

From repository root, on Linux x86-64 with rustc 1.95.0, Python 3, pyelftools and
Capstone (observed 5.0.7):

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-004-i3908-assets-rebuild-rounded-ratio/replay.py
(cd research/work-items/RE-004-i3908-assets-rebuild-rounded-ratio && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/rounded-ratio-cargo" cargo +1.95.0 test --manifest-path src/node115-assets/Cargo.toml --offline --locked -j2
```

Replay takes no arguments, reads the captured ELF, writes transient builds under
`work/rounded-ratio-replay`, and executes only newly compiled authored Rust and
its compiler/runtime dependencies. It never executes the captured node. Builds
are offline, locked, at most two jobs. Native comparison flags: edition 2024,
crate-type lib, emit obj, opt-level 3, overflow-checks yes, codegen-units 1.
Two independent compilations must reproduce the function bytes and relocations.
The safe API and native ABI adapter are compiled into one input-only driver;
expected output is calculated separately with Python arbitrary precision.

## Evidence and comparison

`native.rs` reproduces **279/279 non-relocation bytes**, **279/299 raw bytes**.
The only masks are the five four-byte compiler-recorded operands:

| Offset | Object relocation | Target reference | Checked meaning |
| --- | --- | --- | --- |
| `0x4d` | GOTPCREL, `__udivti3` | slot `0x64dfaf8` -> `0x63efec0` | complete 190-byte compiler-builtins body raw-equal |
| `0x114` | PC32, Location data | `0x6476a48` | `l1/src/spot_meta.rs:1206:57` |
| `0x11a` | GOTPCREL, unwrap_failed | slot `0x64df830` -> `0x1680c10` | exact destination/FDE/body hash pinned in output |
| `0x121` | PC32, Location data | `0x64768d8` | `l1/src/spot_meta.rs:119:33` |
| `0x127` | GOTPCREL, unwrap_failed | slot `0x64df830` -> `0x1680c10` | same panic helper |

Replay reads actual ELF RELATIVE addends for these references, decodes both
Location records and their source path, and checks the masks against the newly
compiled object's relocation records. It compares the newly linked driver's
`__udivti3` symbol with its complete target FDE, without copying target bytes
into the build. Those 190 dependency bytes are separate from the 299 first-party
bytes. Panic implementation equality and diagnostic text equality are not claimed.

`observations.log` retains body hashes, raw comparison totals, all CFG edges,
88 decoded instructions, 38 validated direct-call sites with enclosing FDEs,
callee bounds/hashes and exact test results. Direct xrefs are decoded from each
enclosing FDE, not accepted from an `e8` byte search alone. This is not an
indirect-call census. One consumer is `0x36939f0..0x3693bc1`, call `0x3693b8e`;
its account/asset semantics remain outside this packet.

The API in `src/node115-assets/src/meta.rs`, `SpotMeta::rounded_token_ratio`,
uses a nonzero divisor and returns `Result<Option<u64>, MetaError>`. The native
adapter retains token-row stride 0x158, decimal bytes +0x48/+0x49 and metadata
vector pointer/length +0x20/+0x28. The independently authored native code's
complete byte match binds these operations and their order to the target.
The safe API translates metadata panic paths to existing errors.

Boundary witness: amount `12912720851596686131`, scale 10, divisor 7 yields
`u64::MAX` with floor, but no representable u64 with ceiling. The remainder
increment must carry into the upper quotient word before the fit check. This
is a full-width operation; neither early operand truncation nor a wrapping
u64 multiply is used. Zero is a successful `Some(0)`, distinct from overflow.
Zero amount still validates token metadata. There is no token-zero bypass.

## Validation and limits

- 71,110 driver inputs: every one of 65,536 decimal-byte pairs, exponent 0..19,
  zero, 32/64-bit boundaries, multiply overflow, divisibility, near-overflow
  quotient/remainder combinations, missing metadata, and 2,048 fixed random rows.
  Native Rust, safe API and bigint expectations agree.
- 5,831 static instruction evaluations agree. The existing MIT evaluator's
  u128 division hook uses mathematical unsigned division; the newly established
  raw compiler-builtins comparison separately binds that helper identity.
  A zero divisor is tested statically as the helper fault boundary, and is
  excluded from the safe Rust API by `NonZeroU64`.
- All 299 single-byte target mutations fail comparison, including changed
  relocation operands. Shifted bounds, an omitted relocation, four redirected
  dependency addends and a changed panic Location fail. All 190 single-byte
  mutations of the division dependency fail exact comparison.
- `make doctor verify` and `make reproduce` passed; verbose output is under
  ignored `work/worker26-*.log`. Focused Cargo tests: 48 passed, zero failed;
  doc tests contain zero tests. Full suite/catalogue remain coordinator-owned.
- Initial harness failures, corrected before success: `no_mangle` conflicts
  with `forbid(unsafe_code)` (removed); ELF section symbols can have empty names
  (resolve their actual section name); the initial corpus generated `2^64` at
  exponent zero (cap input at u64::MAX). No product test failure was bypassed.

Assumptions: valid Rust boolean values 0/1; valid allocated metadata; normal
return from dependency division for nonzero divisor. The raw low payload word
on native `None` is not part of the safe API contract. Panic diagnostics differ
because the authored source has its own Locations. This packet establishes a
bounded function and dependency comparison, not original source recovery,
whole-ELF identity, caller closure, or full assets acceptance. Next: connect
these validated rounding semantics to the remaining callers' units and errors.

# RE-005 #3929: two-pass length-prefixed sequence allocation

- Component: serialization; worker 4.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `91b6b65b125fbddacb61338735f63644aeae1826`.
- Main checked by the one authorized fetch: `b7afab269`; no intervening
  bincode-fork changes. No merge, pull, rebase, push, or captured execution.
- Scope: complete ELF-VA FDE `0x5823210..0x582347d` (621 bytes).
  This is a new wrapper proof and production Rust correction, not byte identity.
- New source and evidence: independently authored MIT.

## Missing result and overlap

The mapped inventory lists this as a bracketed uncompared FDE. The
forward-frame-encoders packet identifies its first-pass call to
`0x581dc30`, but does not reconstruct this wrapper. Seed candidates are empty.
The encode-to-vec-and-u8x20 packet already establishes generic two-pass sibling
wrappers; none of that evidence had been integrated into the production
`src/bincode-fork/src/lib.rs::encode_to_vec`, which still encoded once into
a zero-capacity vector. This increment proves the remaining sequence wrapper
and corrects that shared implementation. Prior packets remain intact.

## Observations

The full function is in `target.asm`; `observations.json` preserves its hash,
actual FDE, every direct branch and call, four callee FDEs and hashes, allocator
RELA bindings, and two incoming calls verified by decoding their complete FDE.

1. Read sequence pointer at input+8 and count at input+16. Initialize size to 0.
   Call `0x5822b90` to size the count prefix; success discriminant is 8.
2. Iterate count elements in original order, stride **0x178 (376)**. Each call to
   `0x581dc30` must return discriminant 8; otherwise return the error before
   allocating the output. These are element sizes in memory, not wire lengths.
3. Read the accumulated size. Negative (signed) capacity goes to allocation
   failure with alignment 0; zero uses pointer 1; positive size requests that
   exact capacity through `0x64df480 -> 0x6355830`.
4. Initialize vector length 0; preserve the configuration pair. Call
   `0x5822910` for the same count prefix, then `0x581d360` once per element,
   again with stride 376 and in the same order.
5. Either pass stops at its first error. Second-pass errors copy the error
   payload and deallocate the output when capacity is nonzero. The unwind
   landing pad also conditionally deallocates before `_Unwind_Resume`.
   Success stores discriminant 8 followed by the vector's three fields.
6. Calls at `0x4e45f03` and `0x4e45fa5` are actual instruction boundaries
   inside `0x4e45e70..0x4e46086`. Candidate byte matches outside fully decoded
   owning FDEs receive no xref credit.

The prior primitive evidence identifies the count helpers as usize/u64
little-endian varint writers. Therefore an empty sequence still sizes/writes
one zero octet. The existing first-pass Body9 model supplies a descriptive
element name; this packet does not infer its application identity or claim
that its vector-writing callee is independently recovered here.

## Rust recovery and checks

`src/bincode-fork/src/lib.rs::encode_to_vec` now uses the existing SizeWriter
before constructing a VecWriter with the measured capacity, and propagates
errors from both calls. Both passes receive the same configuration and value.
No dependency, manifest, lockfile, registry, generated file, or gate changes.

`checks.rs` executes only newly compiled host Rust. It checks nine sequence
counts (0, 1, 2, 249, 250, 251, 252, 65535, 65536), literal expected prefix bytes,
payload order, measured capacity, and two complete ordered traversals.
Instrumented test elements deliberately record calls; they do not stand in for
recovered Body9 wire semantics. Failures at all six positions across two passes
over three elements verify immediate propagation and no later visits.

The same test fails against the original single-pass implementation:
count=0 capacity is 8 instead of 1. `baseline.log` preserves that original
failure. Replay independently recompiles that old wrapper and rejects it,
plus four mutants (capacity+1, discarded first-pass error, discarded second-pass
error, omitted writing pass). Twelve target-byte corruptions are also rejected
below the whole-file digest check.

## Reproduce

From the repository root, offline on Linux x86-64:

```sh
make doctor verify >work/serialization-next/doctor-verify.log 2>&1
make reproduce >work/serialization-next/reproduce.log 2>&1
python3 -B research/work-items/RE-005-i3929-serialization-rebuild-two-pass-sequence/replay.py
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=work/serialization-next/cargo \
  cargo +1.95.0 test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
make verify >work/serialization-next/final-verify.log 2>&1
(cd research/work-items/RE-005-i3929-serialization-rebuild-two-pass-sequence && sha256sum -c MANIFEST.sha256)
```

Replay compares the committed static observations exactly, builds/tests production
Rust in debug and release, and compiles the five negative variants serially.
`--write` regenerates only this packet's static exports. No emulation or captured
code execution. Tools: rustc 1.95.0 (59807616e 2026-04-14), GNU binutils 2.42,
Capstone 5.0.7, pyelftools 0.33. Input hashes and test totals are in
`validation.json`; compact raw test output is in `offline.log`.

## Remaining gaps

This corrects call count, allocation timing/capacity, and pass/error ordering.
The existing production error types, SizeWriter overflow policy and allocator
are wire-projection abstractions: native error-layout, allocation failure,
panic/unwind identity and the full 376-byte element ABI remain unproved.
Production VecWriter still uses try_reserve rather than the native backend.
The size-to-usize conversion only adds a portable overflow error; it is
infallible for u64-to-usize on this x86-64 target.
Stateful Encode implementations now run twice and must keep their encoding
stable, as the target's two-pass structure requires.

No compiler-body comparison, normalization mask, whole-node identity, or full
component completion is claimed. Full suite/catalogue checks belong to the
coordinator. Next: recover and compare the 2,244-byte element writer
`0x581d360..0x581dc24` with its first-pass twin, including helper/data closure.

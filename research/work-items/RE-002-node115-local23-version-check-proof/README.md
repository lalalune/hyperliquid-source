# RE-002 #3929 · What does the U64 handoff reveal about version_check?

Foundation / vendored-crates, Linux x86-64 node #115 only.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository revision `182798e7465d540736ff1f8a537a903de3e64e24`.

## Result

The caller presents exactly 64 contiguous bytes to the wide-input consumer.
The observed byte permutation survives both settings of the build script's
coherence switch. This rules out using this handoff to select a version_check
release or infer the more_lengths feature from the machine code alone.

The earlier [verification match](../RE-009-node115-ed25519-consensus-verify/README.md)
identifies the functions and the [sha2 packet](../RE-002-node115-dep-vendored-crates-sha2-0-9-9-proof/README.md)
binds finish. This experiment checks the intervening data flow and the
independent read footprint at the destination. Addresses are ELF VAs.
The verifier reads the PC-relative start and range at FDE +8 for the
three indexed entries below, using the target's signed 32-bit encoding.

| FDE | Half-open range | Inferred role |
|---|---|---|
| cc5330 | 169bd50..169bf23 | VerificationKey::verify |
| fe02b4 | 5c5f540..5c5f66a | Engine512::finish |
| cc45b8 | 168fc40..168feb0 | Scalar52::from_bytes_wide |

The prior rebuilt.bin at offset 550 and target caller are independently
hashed and compared. Raw equality is 439/467 with seven four-byte differences
listed in offline.log. No mask or new placement credit. The entire 104-byte
interval [169be6f,169bed7) is equal. Assuming SysV preservation of R15
across the indirect call, finish receives RSP+32 in RDI at 169be6a.
Eight qword loads, eight BSWAPs and eight stores reverse each word in place.
At 169bee7 RSI points to the same storage and RDI to RSP+288.
The straight-line callee prefix before RSI reuse at 168fe33 has 36
RSI-relative reads spanning offsets 0 through 63 once each. The last two
loads recover offsets 32 and 38..39 out of order. Changing the displacement
at 168fddd from 0x26 to 0x25 in a private copy preserves instruction length
and total width but duplicates offset 37 and drops 39. The footprint check rejects it.

## Source experiment

The prior RE-009 Cargo.lock connects ed25519-consensus through sha2, digest
and generic-array to version_check. This is evidence about that reconstruction.
The probe uses the licensed version_check-0.9.5 and generic-array-0.14.9
under src/node115-db/vendor and typenum-1.20.1 from the precompile vendor tree.
Source hashes cover Cargo.toml, build.rs and src Rust files in sorted order
with NUL after each relative path and file. The generic-array manifest
specifies 0.9 as a build dependency. version_check's src/lib.rs queries
RUSTC and compares parsed versions. Running the real generic-array build.rs
with rustc 1.95.0 selects relaxed_coherence (threshold 1.41) and
ga_is_deprecated (1.65). A missing compiler selects neither.

In src/impls.rs the U64 conversion requires more_lengths. With that feature,
the modern branch supplies From and hence blanket Into. The fallback supplies
only Into. The two type-check failures in offline.log distinguish those
constraints. Four successful builds of the independent MIT probe produce
identical 87-byte encode sections. The verifier tracks symbolic byte indices
through each compiled load, swap and store. It compares the resulting mapping
to the target, allowing different register allocation, base address and
instruction order. The standalone probe takes RDI and returns directly.
It does not reproduce the caller's instruction bytes or implement verification.

## Offline replay

From repository root with work/ present, Python 3.11+, Capstone 5.0.7,
pyelftools 0.33 and installed rustup 1.95.0 toolchain with Linux x86-64
target libraries. Tested on macOS arm64 in a temporary tree with the prior
lock and rebuilt corpus copied unchanged. Only the host build script and
compiler tools run. Linux objects are inspected statically. Temporary compiler
outputs stay in work/. No Cargo resolution or network access.

```sh
p=research/work-items/RE-002-node115-local23-version-check-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

No verified target dependency on 0.9.4 or 0.9.5, exact trait invocation,
original build flags, or runtime behavior follows. No gate change.
A target-linked build record distinguishing the host dependencies would
be needed to resolve release identity.

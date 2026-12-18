# RE-008 #3926: strict lower bound in a 96-byte ring

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference: `a07ab7022f`. Owned lower-half FDE:
`[0x24c4810,0x24c490a)`, 250 bytes. No captured executable is run.

## Observations and inference

The complete leaf implements an unsigned strict lower bound over a VecDeque
of 96-byte records, comparing the first eight bytes with a borrowed u64 key.
The two physical slices are searched in logical order. Equal keys are kept on
the right of the partition. No row payload is read beyond its first word.
`main.rs` independently instantiates the public Rust standard library operation.
The remaining 88 bytes are opaque: their actual fields and the key's domain
name are unresolved. These are memory layouts, not a recovered wire format.

The retained inventory calls this a `caller-only` consensus candidate. Its
observed caller is the library instance `[0x2dd0650,0x2dd0b4c)`, with a direct
call at `0x2dd070a`. That caller subtracts the returned prefix length from the
ring length. The packet checks that dispatch, but does not reconstruct the
caller's allocation, error handling or row-copy path. This is rust-alloc
monomorphization evidence, not first-party consensus ownership proof.
For #11359 it establishes only the strict boundary primitive used by the
retained-ring selection path; synchronization protocol and wire validation
remain open.

## Build and comparison

Rust 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3,
ThinLTO, 16 codegen units, checked overflow, tikv-jemallocator =0.6.0,
linked with `--emit-relocs`. All dependencies are repository-vendored.
Taking the partition function's address through `black_box` preserves its
standalone monomorphization. The ordinary inlined call experiment produces
263 bytes, not the target's 250; opt-level 2 did not remove that mismatch.
No assembly, inserted operands, relocation masks or target-derived source bytes
are used. The archive is extracted only from the compiled ELF symbol.

The verifier performs two independent clean offline builds with empty
CARGO_HOME, checks the complete symbol and FDE extent, and rejects every
single-byte mutation. It also builds the incorrect inclusive `<=` predicate
and requires a mismatch. All leaf branches must land on instructions inside
the leaf; no call, RIP-relative reference or ELF relocation is permitted.
The CIE and function range are compared; the CIE pointer and function
start are decoded separately. FDE padding lengths differ: both records must
have zero augmentation length followed only by DW_CFA_nop. This is equivalent
leaf unwind behavior, not raw FDE identity. No LSDA occurs in this leaf. Whole-image unwind tables are out of scope.

## Evidence and reproduction

Change types: non-ui

Proof of change: `records.json` binds source digests, the target FDE, CFI,
caller instructions and raw byte comparison. `rebuilt.hex` is independently
compiled code. No acceptance gate is changed.

Test results: `offline.log` records two builds, strictness and byte-corruption
controls and offline tests. `repository-checks.log` records repository checks,
including any pre-existing failures; it must not be read as a passing gate.

Runtime logs: offline comparison and test output only. Captured code is never
executed and no public network protocol is exercised.

From the repository root:

```sh
python3 research/work-items/RE-008-node115-consensus-low-ring-lower-bound/verify.py --rebuild
python3 tools/run_tests.py --only test_consensus_low_ring_lower_bound_115.py
p=research/work-items/RE-008-node115-consensus-low-ring-lower-bound
TMPH=$(mktemp -d)
CARGO_HOME="$TMPH" CARGO_TARGET_DIR="$PWD/work/ring-tests" cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
rm -rf "$TMPH"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The Rust tests cover empty, contiguous and wrapped rings, duplicate keys,
zero and the signed/unsigned boundary, and `u64::MAX`. Python tests mutate
caller instructions and unwind records. Next resolve the 96-byte row's
concrete type and the caller's retained-suffix copy semantics.

Disassembly and repository logs retain all content with trailing whitespace removed.

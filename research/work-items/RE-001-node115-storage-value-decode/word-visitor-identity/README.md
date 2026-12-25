# RE-011 #3918 storage byte visitor and length rejection

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `bdc20a8ecc57c6a11e44d07d4f9bc59403ee9ea2`, evm storage reader.
Independent Rust in `src/node115-storage-value-decode/{lib,visitor}.rs`.
No external crates. The diagnostic uses the Rust alloc library. Consumers
linking the new module need allocator support. No captured code was run.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0. The script uses temporary files under work.
The parent packet supplies the original artifact checks and marker fixtures.

```sh
mkdir -p work/i3918
d=research/work-items/RE-001-node115-storage-value-decode
p=$d/word-visitor-identity
python3 "$p/replay.py" >work/i3918/raw
diff -u "$p/comparison.txt" work/i3918/raw
python3 "$d/verify.py" >work/i3918/base.json
diff -u "$d/verification.json" work/i3918/base.json
python3 "$d/reference.py"
c=src/node115-storage-value-decode
cargo +1.95.0 fmt --manifest-path "$c/Cargo.toml" -- --check
cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml"
cargo +1.95.0 test --offline --release --locked --manifest-path "$c/Cargo.toml"
cargo +1.95.0 clippy --offline --locked --manifest-path "$c/Cargo.toml" --all-targets -- -D warnings
sha256sum -c "$d/MANIFEST.sha256"
```

## Evidence

Change types: non-ui
Test results: [offline output](tests.txt) covers five tests per profile,
including the 4,716-case reference, all 256 single-bit inputs and seven
rejected payload lengths. The parent verification output reproduced exactly
(23 windows, 489 facts, 35 rejected mutations).
Proof of change: previously the conversion loop was inline and discarded
length errors. The new visitor exposes the complete-payload diagnostic.
The decoder still checks length and UTF-8 first and returns its original
marker on rejection. Only the visitor's successful conversion is shared there.
Runtime logs: [two-build static comparison](comparison.txt) preserves both
full bodies as hex, source and object hashes, FDE records, offsets, ELF
relocation types, addends, destinations and corruption counts.

All addresses are linked ELF VAs, ends exclusive. The parent reader's
`0x3152307` calls `0x43ca520`. A 32-byte input reaches four descending
loads and byte swaps. The stores at output +8 through +32 precede tag 0.
The other branch at `0x43ca55a` passes length and an expected-value trait
object to `0x2f7fe90`, then publishes tag 1. The 32-byte vtable at
`0x6485b08` has size 0, alignment 1 and a relative relocation to
`0x43513c0` at +24. The formatter references the 64-bit 256 at
`0x459040` and format data at `0x4369b8`. The length helper references
`0x44a7ff`. The resulting message is inferred from these templates and
the two integer formatting references. Native allocation remains open.

## Implementation and comparison

Two independent rustc -O PIE object builds agreed. The replay compares
complete rustc symbols against decoded .eh_frame extents. It resolves
only four-byte compiler relocation operands using destination minus
next PC. No other bytes are masked. For each byte a bit flip in the
target must fail even inside a displacement.

| Linked VA range | Raw equal | After resolution | Relocation offsets |
| --- | ---: | ---: | --- |
| 0x43ca520..0x43ca58e | 102/110 | 110/110 | 0x46, 0x59 |
| 0x2f7fe90..0x2f7feed | 78/93 | 93/93 | 0x24, 0x3a, 0x46, 0x50 |
| 0x452a050..0x452a060 | 16/16 | 16/16 | none |

## Results and limitations

Controller candidates are the first two ranges, subject to dependency
attribution. The last is the already registered foundation display shim.
The visitor to helper edge and helper to shim edge have compared bodies.
The GOT slot for integer display points to 0x1689420. The formatting
sink 0x3046740 and integer display internals remain opaque. Source enum
layout beyond the visitor, error ownership and original type names are
unproven. No registry edit, gate, runtime or whole-ELF claim. Next compare
the formatter reached through the vtable at 0x43513c0, where the first
build orders the formatter loads differently.

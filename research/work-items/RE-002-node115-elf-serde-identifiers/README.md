# RE-002 #3929 · Serde identifier methods in RELRO

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `92c7269975b6101051288abd25b60c83e38b869f`. Foundation allocation,
vendored dependencies only. Which relocated methods implement the two
identifier diagnostics generated in serde_derive's de/identifier.rs?

The concurrent [linked formatter comparison](../RE-002-node115-json-expected-literals-link/README.md)
in 1acc23ea7 covers all 285 addresses with identical target hashes and
raw-equal linked bodies. That packet owns the registry entries. The counts
below describe the earlier snapshot. This probe independently checks the
2,021 RELRO slots and contributes zero additional registered windows.

## Evidence

Change types: non-ui

Proof of change: The baseline catalogue leaves 5,254 of the 13,973
distinct RELRO text destinations without an aligned window. This comparison
reduces that to 4,969. The older 5,478 figure predates the baseline.
[Records](records.json) use ELF VAs and decoded byte offsets in
[bodies.bin](bodies.bin), the two unlinked Rust object excerpts.

| Diagnostic | New FDEs | Method slots | Distinct literal VAs | Raw equal bytes |
|---|---:|---:|---:|---:|
| field identifier | 188 | 1,555 | 1 | 3,948 / 4,700 |
| variant identifier | 97 | 466 | 15 | 2,039 / 2,425 |

Both source symbols implement serde_core's Expected::fmt. Each 32-byte
source table has three words (0, 0, 1) and R_X86_64_64 at +24 naming the
method. The target has the same header with no dynamic relocation in those
three words and an R_X86_64_RELATIVE addend equal to an exact FDE start at
+24. For example, 0x14c2a00 takes its writer and vtable from the formatter
at RSI and RSI+8, selects the function at vtable+24, loads the 18-byte
slice at 0x48210e and tail jumps. Each source and target extent is 25 bytes.
The sole mask is R_X86_64_PC32 at +14, width 4, addend -4. Replay resolves
the object symbol and length, checks every target literal, then encodes
literal VA minus (method VA + 18) and compares all 25 bytes. This uses
observed placement. It does not predict the final link map. All 7,125
bytes agree after placement. Zero entire windows are raw equal.

Four existing registrations retain their attribution. Method 0x26a1780
also emits the variant text, but slot 0x64241d8 has size 16 and alignment
8 so it is excluded. These zero-sized visitors were outside the earlier
1,639 non-null drop candidates. Identical formatting behavior leaves
concrete deserializer types and callers unresolved. No gate change.
Next, trace the nonzero receiver's caller and compare its layout.

Test results: [Offline log](offline.log) covers two independent ThinLTO
builds with identical object hashes, a synthetic MessagePack test per build,
and Python replay including every single-byte mutation, a shifted literal
address and a truncated extent for each method.

Runtime logs: [Local compiler and static comparison output](offline.log).
No captured binary ran. No external service or chain interaction.

## Reproduce from the repository root

Use Linux x86-64, Python 3.12.3, Rust 1.95.0 and the unmodified vendored
sources in src/node-runtime/vendor. Cargo.lock pins the 12 dependencies.
All offer MIT terms, with Unicode-3.0 also applying to unicode-ident.
The [manifest](Cargo.toml) sets opt-level 3, overflow checks, ThinLTO and
one codegen unit. Use two empty output directories.

```bash
set -eu
p=research/work-items/RE-002-node115-elf-serde-identifiers
(cd "$p" && sha256sum -c MANIFEST.sha256)
function cargo_probe() {
  cargo +1.95.0 --config 'source.crates-io.replace-with="vendored"' \
    --config "source.vendored.directory=\"$PWD/src/node-runtime/vendor\"" \
    "$@" --offline --locked --manifest-path "$p/Cargo.toml"
}
for d in a b; do
  export CARGO_TARGET_DIR="$PWD/work/elf-$d"
  RUSTFLAGS=-Csave-temps cargo_probe build --release
  cargo_probe test
done
python3 -B "$p/replay.py" work/elf-{a,b}/release/deps/*.identifier_probe.*.o
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_elf_serde_identifiers_115.py
```

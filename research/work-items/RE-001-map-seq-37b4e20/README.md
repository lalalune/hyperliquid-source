# RE-001 #3906 · Which pair layouts fit three JSON sequence visitors?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree e32cc41f15. Static analysis only. No gate change.

## Evidence

Each reader calls a separate complete .text FDE. Addresses are ELF VAs and
ends are exclusive. The final columns count equal bytes before placement
and equal bytes outside the compiler relocation fields.

| Reader call | Visitor | End | Stride | Raw | Outside fields |
|---|---|---|---:|---:|---:|
| 0x3c9ba81 | 0x37a1460 | 0x37a163a | 40 | 445/474 | 442/442 |
| 0x3c829c1 | 0x37a2430 | 0x37a2605 | 56 | 440/469 | 437/437 |
| 0x3caa631 | 0x37b4e20 | 0x37b503c | 41 | 511/540 | 508/508 |

The first two visitors test a byte at pair offset 32 against 3 (error)
and 2 (end of sequence) at 0x37a1509/1531 and 0x37a24d9/2504.
They copy seven and 23 trailing bytes respectively. The empty vector
pointers are 8 and 4. Changing the 56-byte model to alignment eight
changes just the immediate at +0x2c outside relocations.

The [41-byte reader](../RE-001-map-reader-3caa540/README.md) raised a
question about a 20/21 split. Its sequence visitor tests a separate
error byte at 0x37b4ee3, loads the byte at pair offset 20 at 0x37b4f0f
and compares it with 3 at 0x37b4f27. A 16-byte store at 0x37b4ec3 and
four-byte store at 0x37b4ecc fill offsets 21 through 40. A nested Option
models this niche. Removing one Option keeps the extent but changes the
end marker at +0x10a from 3 to 2. The split is consistent with both
visitors. Original Rust types, valid payloads and nested JSON formats
remain unresolved.

## Implementation and comparison

[models.rs](models.rs) instantiates the independent
[SmallMap implementation](../RE-002-node115-elf-json-small-map/README.md)
using its unchanged driver, path dependencies, vendored serde_json and
lockfile. Two clean ThinLTO builds with overflow checks, opt-level 3
and 16 codegen units produced the same three complete STT_FUNC sections.
The driver is never linked or executed. The synthetic SmallMap tests
cover both JSON forms, duplicates, invalid inputs and the 64/65 boundary.

All three rebuilds are independent controls for the existing
`node115-dcopy-37a1460`, `serde-family-b-37a2430` and
`p06-l1map-readers-37b4e20` windows. They receive no new credit.

Three relocation-qualified visitors, zero raw-equal. Of 1,483 bytes,
1,396 agree raw and all 1,387 outside the 24 four-byte PC32, PLT32
and GOTPCREL fields agree. [bodies.bin](bodies.bin) preserves the compiler
bytes. [census.json](census.json) records each operand, source symbol,
GOT resolution, FDE, CFI, 16-byte LSDA and negative comparisons.
[census.py](census.py) checks the direct calls, both deallocations via
0x64df4a0, growth slots, the literal `duplicate key` at 0x79dce8,
error constructor and unwind PLT. Each shifted operand, single unmasked
byte flip and one-byte extent change is rejected. FDE comparison omits
the CIE delta, PC and LSDA pointer. CIE/personality and whole-ELF
placement remain open. No vtable operand occurs in these three bodies.

Call roles are inferred from the model. Matching call sites does not
establish identity of the three next-element readers, builders, vector
growth, allocator, error and unwind routines. Neither 0x3c9b990 nor
0x3c828d0 is credited here. Next check which fields the builder at
0x3cb8b40 compares to distinguish 56-byte layouts with identical copies.

## Reproduce

Run from the repository root on Linux x86-64. [Offline output](offline.log)
records versions, build warnings, checks and test results. Use new build
directory names. The two objdump endpoints below include both nearby
visitors in the first range and the third in the second.

```sh
p=research/work-items/RE-001-map-seq-37b4e20
mkdir -p work
bash "$p/build.sh" i3c
bash "$p/build.sh" i3d
python3 -B "$p/census.py" work/i3c work/i3d
cargo +1.95.0 test --offline --locked -j4 --manifest-path work/i3c/model/Cargo.toml -p small_map --target-dir work/i3ctest
objdump -d -Mintel --start-address=0x37a1460 --stop-address=0x37a2605 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x37b4e20 --stop-address=0x37b503c artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use --write to regenerate bodies and records.

# RE-010 · Six named-MessagePack digest helpers in node #115

- Component ID: `l1-shared` (issue #3914)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for the bytes, inference for names and payload types
- Addresses are linked virtual addresses. The binary was read as data and never executed.

## Question and result

Which Rust produces the `l1/src/utils.rs` hash helpers at lines 19 and 28?
Both encode a value with `rmp_serde::to_vec_named`, unwrap the result and hash
the buffer. Line 19 uses Keccak-256 and line 28 uses BLAKE3. The
[source](harness/src/hashing.rs) reproduces all six complete functions.

| FDE | Bytes | Raw equal | Function | Location |
| --- | ---: | ---: | --- | --- |
| `0x38d2920..0x38d2af8` | 472 | 410 | `rmp_blake3` | 28:43 |
| `0x38d2b00..0x38d2cd8` | 472 | 410 | `rmp_blake3` | 28:43 |
| `0x38d2ce0..0x38d2ee5` | 517 | 463 | `rmp_keccak256` | 19:42 |
| `0x38d2ef0..0x38d30f5` | 517 | 463 | `rmp_keccak256` | 19:42 |
| `0x38d3100..0x38d3305` | 517 | 463 | `rmp_keccak256` | 19:42 |
| `0x4e36af0..0x4e36d11` | 545 | 491 | `rmp_keccak256` | 19:42 |

That is 3,040 bytes in six FDEs. Zero are raw equal as whole bodies and all six
are relocation qualified: 2,688 of 2,688 non-relocation bytes agree and 2,700
of 3,040 bytes agree before masking. The mask is 88 four-byte fields taken from
the compiler object (PC32, PLT32 and GOTPCREL). No relaxation, padding or
truncation is used. Three distinct compiled bodies cover the six windows.

## Relation to the earlier packet

[RE-001-i3914-utils-rmp-hash](../RE-001-i3914-utils-rmp-hash/README.md) was
written independently and reached `main` first with the same six functions. Its
stored bodies equal the ones here, and the window IDs below are shared with it.
Its documented `--rebuild` gave the four Keccak bodies on this machine but not
the two BLAKE3 bodies: 491 bytes instead of 472. Its manifest sets
`codegen-units = 1` for every crate, which probably lets `Hasher::finalize` be
inlined. This packet adds a locked clean build that yields all six bodies, uses
`rmp_serde::to_vec_named` without outlining shims, and checks the destination
of each masked operand. It is therefore the registered evidence.

## Observations

* `0x38d2920` loads the eight words at `0x457ae0`. SHA-256 and BLAKE3 share
  them. The calls resolve to `Platform::detect` (`0x160bee0`),
  `Hasher::update` (`0x160b3a0`) and `Hasher::finalize` (`0x160bcd0`), so this
  is BLAKE3. The "SHA-256 IV" wording in the
  [closure dossier](../RE-010-node115-l1-shared-closure/README.md) is wrong for
  this function. `src/l1-shared` already records the correction.
* The five functions at `0x38d....` pass the buffer to an out-of-line
  `write_named`. `0x41d4b30` then writes a two-element array from two pointers.
  The `0x4e36af0` copy builds the serializer itself and calls the `Vec`
  serializer at `0x531bff0`, which steps through 0x38-byte elements.
* In the BLAKE3 functions one landing pad covers the detect, update and
  finalize calls. Writing the three calls directly in the generic function
  gives a second pad and two extra bytes. Moving them to a plain function that
  ThinLTO inlines gives the target bytes. BLAKE3 1.8.2 and 1.8.5 were tried
  only with the direct form. They differ outside the landing pads too (486 and
  684 bytes), which supports 1.7.0.

Each masked operand is also resolved in the target. Slots must reach the
callee the compiler named. The unwrap text, the `Location` path, line and
column, the error vtable and the BLAKE3 initial value are read back and checked.
`records.json` lists every destination.

## Reproduce

`rustc 1.95.0`, edition 2021, optimization level 3, overflow checks, ThinLTO
and the default codegen-unit setting. An explicit `codegen-units = 16` changes
how `tiny-keccak` is split and breaks the match. Dependencies are locked in
`harness/Cargo.lock`. serde 1.0.228 is used because 1.0.229 is yanked. Run from
the repository root, after `cargo fetch` for the harness.

```sh
python3 research/work-items/RE-010-node115-l1-shared-hash-byte-matches/verify.py
python3 research/work-items/RE-010-node115-l1-shared-hash-byte-matches/verify.py --rebuild
python3 -m unittest -v tests.test_l1_shared_hash_byte_matches_115
(cd research/work-items/RE-010-node115-l1-shared-hash-byte-matches && sha256sum -c MANIFEST.sha256)
```

The default mode compares the stored compiler output. `--rebuild` compiles the
harness and requires identical bytes and records. Six controls must fail: a
changed target digest, a changed opcode, a missing relocation, an extended
body, a wrong FDE end and a wrong source location. Output is in
[validation.txt](validation.txt).

## Limits

The payload structs are stand-ins chosen for argument shape. Their field names
and the real payload types are unknown, and the serializers at `0x41d4610`,
`0x41d4b30` and `0x531bff0` are not compared. The harness source lines differ
from the target, which only affects the masked `Location` operands. Unwind
tables are not compared. The `l1-shared` identity gate stays false.

Next question: which payload types reach the three Keccak copies from
`0x3c48f91`, `0x46dbaf6` and `0x421de5b`.

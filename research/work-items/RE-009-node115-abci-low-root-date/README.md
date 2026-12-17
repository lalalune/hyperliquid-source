# RE-009 #3923 · Calendar dates in ABCI state-root leaves

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet builds on the [root writers](../RE-009-node115-abci-low-root-writers/README.md)
at commit c8e5c75db3. One new first-party FDE is compared. No gate change.

## Observations

Three registered root-map visitors (ELF VAs 0x3c51940, 0x3c63df0,
0x3c650b0) address descriptor 0x6476f30 at 0x3c51aea, 0x3c63f95 and
0x3c65255 respectively. The three-child visitor 0x3d1ead0 also uses
it at 0x3d1eb06 for the field at +0x40. Both this descriptor and
0x648ee18 have size and alignment 4. Their visit entries lead through
0x150d550 and GOT slot 0x64df5f8 to 0x141bdb0..0x141beb9. Neither the
thunk nor the descriptors receive credit.

The input dword shifts arithmetically right by 13 to extract the year.
Bits 4..12 give the ordinal. The arithmetic adjusts nonpositive years by
400-year cycles of 146097 days and includes the leap-century corrections.
0x141be1a saves the result. The leaf path writes the signed count as
four little-endian bytes. The calculation precedes the branch rejection.
The ordinary four-byte writer at 0x141bd00 would feed different bytes
for the same stored input. The year 1 starts at day 1 and the preceding
day is day 0.

## Implementation and comparison

`writers.rs` uses the project's vendored Chrono 0.4.38 with default
features disabled and the preceding packet's buffered BLAKE3 adapter.
`NaiveDate` and `Datelike::num_days_from_ce` are inferred from the
layout, arithmetic and compiled comparison. This result cannot determine
the original Chrono revision or which application-level date each caller
represents. Only valid inputs are modeled.

The verifier uses the preceding packet's ELF reader and comparator.
It resolves both linked GOTs, direct calls, error literal and unwind
import, checks the source .rela.text kinds against decoded operands in
both images, and compares the full buffered fallback separately.
`bodies.bin` contains only the unchanged linked date function. All
arithmetic bytes are unmasked. The 265-byte FDE has 238 raw-equal
positions and 233/233 equal outside eight four-byte displacements.
`records.json` retains all raw difference positions and destinations.
Nineteen controls reject an opcode change, a truncated body, a false
kind and a changed displacement on either side at each field. The unit
tests also redirect the thunk and cover year zero, negative years, 1900,
2000, the Unix epoch, invalid dates and a non-leaf destination.

## Reproduce

From repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, Rust 1.95.0 (59807616e), with C build tools for the
vendored jemallocator, run

```sh
p=research/work-items/RE-009-node115-abci-low-root-date
python3 "$p/verify.py"
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/probe" cargo test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -m unittest -v tests/test_abci_low_root_date_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two independent offline builds use empty Cargo homes, edition 2021,
opt-level 3, ThinLTO, 16 CGUs, overflow checks, tikv-jemallocator 0.6.0,
and --emit-relocs with relaxation disabled. See `offline.log` for hashes
and test output. No captured code runs. Full transitive helper identity,
unwind metadata, invalid packed representations and the component
denominator remain open. Next trace the creation edge at 0x150d540.

## Linked replay

The current source comparison uses the BLAKE3 layout in 47de09e9d8
(merged base 95076ce19a). The verifier requires two byte-identical
fresh ELFs per checkout. A separate checkout of the original writer
probe also produced identical pairs locally, but changing checkout paths
changed symbol hashes, section addresses and linked displacements. The
first raw-only replay failed there. Rebuilding after the BLAKE3 layout
change also moved calls.

Replay checks the committed bytes against the manifest and original
raw differences. Fresh builds must independently pass the full target
comparison, with identical kinds, offsets, target slots, destinations,
literal values and roles. Only the recorded four-byte relocation fields
can vary between recorded and fresh bodies. The verifier reports whether
those linked bytes are identical and never copies operands between builds.

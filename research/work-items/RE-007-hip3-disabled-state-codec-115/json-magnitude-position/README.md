# RE-010 #3920 HIP-3 numeric magnitude error coordinates

Component dex-registry. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 70c810ad8e8a910644d81d8c4c0ecca52f183f01 plus this change.
Non-UI. Bounded reconstruction from NumberStart through magnitude failure.

## Reproduce

At repository root, Python 3 with Capstone 5.0.7, rustc 1.95.0 and
the existing crate lockfile. The ELF is read only as data.

    c=src/node115-hip3-disabled-state-codec
    p=research/work-items/RE-007-hip3-disabled-state-codec-115
    e=$p/json-magnitude-position
    python3 $e/replay.py | cmp - $e/offline.txt
    python3 $p/json-key-position/replay.py
    cargo test --offline --locked --manifest-path $c/Cargo.toml
    cargo clippy --offline --locked --manifest-path $c/Cargo.toml --all-targets -- -D warnings
    rustfmt --edition 2021 --check $c/src/lib.rs $c/tests/numeric.rs $e/probe.rs

## Evidence

offline.txt records complete FDE disassembly, hashes and VAs. Readers
at 0x1d76380 and 0x3ef2440 write cursor +40 at relative +0x25.
A second digit after zero reaches error 13 at +0x46 and calls
0x1d75420 or 0x3ef1a90. These compute min(cursor+1,length) without
writing back. Bad initial bytes reach +0x16e with the same code
but jump to the common EOF continuation at +0x131, after the EOF
code 5 store. That route calls 0x1d77b20 or 0x3ef3450 using the
current cursor. All four call 0x5c56920. As in json-key-position,
interpret its indirect calls as reverse LF search and LF count.
The observed pair uses the byte distance since LF and count plus one.

## Implementation and comparison

src/lib.rs adds read_positioned_magnitude after the sign handoff,
sharing the forward position scan with keys. Previously the magnitude
API exposed only failure category and cursor. tests/numeric.rs exercises
separate position and cursor, including a split UTF-8 scalar.
The json-unit-value driver builds probe.rs and the library at rustc
edition 2021 opt levels 0 and 3. Four prefixes cross the ASCII range,
two multibyte scalars and EOF. The two hashes after each mutation set
cover newline-delimited hex inputs then expected rows.

## Results and limitations

Repeated identical offline logs. Each copy matched 1044/1044 at each
level for failure code, line, column and cursor or successful cursor.
Omitting lookahead changed 40 cases, adding it to malformed first bytes
changed 480, and replacing LF with CR changed 266. All 28 Rust tests,
Clippy and formatting passed. Existing key replay matched 2116 per build.
No masks, compiled byte claim, registration or gate. Allocation, unwind,
dynamic search dispatch and complete ELF identity remain open. Next
compare missing fraction digits against consumed bad exponent bytes.

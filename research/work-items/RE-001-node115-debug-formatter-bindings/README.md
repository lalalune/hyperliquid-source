# RE-001 · #3906 · Debug formatter bindings in node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question

Which values do the reference formatters print? The [retirement audit](../RE-001-node115-foundation-fde-twins/retired-canonicals.json)
preserves nine ambiguous comparisons in this family. The original canonical
and the replacement candidate can differ in both text and call targets.
The [probe](probe.rs) instantiates four Debug implementations together.
Three offline builds produced the same [unplaced sections](compiler.bin),
[compiler symbol and relocation records](templates.json) and
[comparisons](bindings.json).

## Observations

A search of complete `.text` FDEs at the compiler sizes requires equal
bytes outside all ET_REL fields and the name at the first PC-relative
reference. For each resulting root the verifier follows every code,
literal and table reference, recursively through the integer, option
and list formatters. Addresses are virtual addresses in the pinned ELF.

| Compiler role | Target entries | Length | Distinguishing evidence |
| --- | --- | ---: | --- |
| Window | 0x14d3350, 0x1717d20, 0x17a6330, 0x2a8d6e0 | 296 | Two calls each to a 159-byte signed formatter |
| Length | 0x16a2490, 0x5c39370 | 296 | Two calls each to a 419-byte unsigned formatter |
| ErrorStack | 0x14c28c0, 0x475b9e0, 0x5d00a30 | 296 | List at 0x1534720, 0x475b740 or 0x5d01af0 respectively |
| Utf8Error | 0x1609850, 0x1629a30, 0x16a0de0, 0x2c7bfa0, 0x46dc980, 0x5c3bc20 | 221 | Names `valid_up_to`, `error_len` and two one-method tables |

Window and Length have **identical unlinked instruction bytes**.
Their compiler symbols end in `hcbc0731206ab7a34E` and `heed56562b961c8cdE`.
The references at +38 select different six-byte names. At +113 and +226
the objects reference different integer methods. For example, the two calls
at 0x14d3350 reach 0x15ea8f0, while those at 0x16a2490 reach 0x16a0c30.
Redirecting both calls preserves byte equality outside the relocation
fields and fails the child check.

The two 205-byte list bodies dispatch through 9-byte adapters at 0x14c2870
and 0x5d00d70 to the same 789-byte OpenSSL error formatter at 0x5bacbc0.
The 512-byte variant at 0x475b740 makes three GOT calls to that formatter.
It is a separate, previously compiled `native_tls` section from the
[Wave 2 archive](../RE-002-node115-thinlto-wave2-census/). The alternative
and its field roles are explicit in the verifier. It has no fresh build or
unwind credit here.

Each Utf8Error references a 421-byte usize formatter and a 346-byte
Option formatter that reaches a 304-byte u8 formatter. The shared
PadAdapter tables refer to write_str, write_char and write_fmt at
0x1686bd0, 0x1686b70 and 0x168aa10. Across the graph the verifier checks
195 literal references, 79 code references and 31 uses of 15 distinct
tables. It checks all 65 method pointer occurrences through relative
relocations, plus the first 24 bytes of each table.

## Comparison and limits

The code mask covers only compiler PC32, PLT32 and GOTPCREL fields,
four bytes apiece with addend -4. The resolved address is the field VA
plus its signed displacement minus the addend. GOT and method pointers
use the ELF relative relocation map. No target operands enter compiler.bin.

| Comparison | FDEs | Bytes | Raw equal bytes | Equal outside relocation fields |
| --- | ---: | ---: | ---: | ---: |
| Roots | 15 | 3,990 | 3,527 | 3,510 / 3,510 |
| Further helpers including the earlier list | 37 | 12,578 | 11,625 | 11,562 / 11,562 |
| Fresh compiler comparisons only | 51 | 16,056 | 14,684 | 14,604 / 14,604 |
| New dependency rows only | 6 | 1,464 | 1,303 | 1,296 / 1,296 |

The last two lines are subsets of the first two. None is wholly equal.
The six new rows at 0x14c2870, 0x14c28c0, 0x14d3350, 0x16a2490,
0x4529ef0 and 0x46dc980 use distinct emitted sections. They retain the
unplaced bytes and count as rust-core dependencies under Foundation.
Other copies with different destinations remain comparison evidence.
All retired IDs stay retired.

The compiler emits a zR CIE matching the 24 bytes at 0xca6ed8. Re-encoding
the FDE back-reference and PC-relative initial location at the observed
frame addresses reproduces 43 of 51 FDEs. Both Length and all six
Utf8Error FDEs have an extra four trailing DW_CFA_nop bytes in the object
and a correspondingly larger record length. The records preserve both
forms, 2,656 bytes after placement versus 2,624 in the node. All other
bytes must match, including every frame instruction.

The names and child roles support these format layouts. The local Window
type models a signed field. Its originating crate, the exact source
versions in the node and the complete set of callers remain unknown.
The eight leaf methods (field, entry, pad_integral, Display, three
PadAdapter methods and Error) have matching bodies outside 69 fields.
Their own destinations are unresolved. No first-party attribution,
component denominator or gate changes.

## Offline replay

Use the locked Cargo cache with Rust 1.95.0, pkg-config and the OpenSSL
development library. The release profile enables ThinLTO, 16 codegen
units and overflow checks. The probe and target executables never run.
New code is MIT. The locked Rust and der inputs retain their MIT or
Apache-2.0 terms and the openssl crate retains Apache-2.0.

```sh
p=research/work-items/RE-001-node115-debug-formatter-bindings
(cd "$p" && sha256sum -c MANIFEST.sha256)
for run in a b c; do
    out=work/debug-formatter-$run
    bash "$p/build.sh" "$out"
    python3 -B "$p/verify.py" --objects "$out/release/deps"
done
python3 -B "$p/verify.py"
python3 -B -m pytest -q tests/test_foundation_debug_bindings_115.py
```

[Offline log](offline.log) includes the toolchain, three compiler replays,
the archived replay and the controls. The tests change a non-relocation
byte in each fresh comparison, swap the integer calls and a method slot,
corrupt a field name and change frame instructions and padding.

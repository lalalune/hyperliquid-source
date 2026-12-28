# RE-001 #3906 and RE-002 #11364 | Parser results and the startup grace branch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Build reference 9b9f00cfa07d8cc63db023684e2d9c3d14bb5d35. Replay and
registry check at b60e533502b477f602f0e08ae4f29b38036f51e9 plus this
packet. Offline compiler objects and static target reads only. The Rust
test executable exercises text conversion. No captured program ran.

## Observed caller behavior

| Function | ELF VA | Size | GOT slot | Selected calls |
| --- | --- | ---: | --- | ---: |
| [Decimal calendar date](../RE-025-i3924-yyyymmdd-date/) | 0x150d330 | 491 | 0x64e0b80 | 1 |
| [Address from text](../RE-011-i3917-address-text/) | 0x150d640 | 769 | 0x64e0b88 | 21 |
| [Startup grace](../RE-001-node115-foundation-start-grace/) | 0x1547310 | 433 | 0x64e0b50 | 1 |

The address parser writes byte 0 at +0x1f4 and byte 1 at +0x2e9.
[Twenty-one sites in sixteen functions](branches.json) compare a stack
byte with 1 immediately after the call. Three branch on equality and
eighteen on inequality. These are consistent with 1 indicating failure.
The caller list covers selected direct RIP-relative slot calls. Register
calls and other possible entry paths remain open.

The decimal parse error path writes 1 at +0x1c6. At 0x44921c3 the caller
invokes the date parser, compares the byte at RSP+0x30 with zero and
branches to 0x4492d37 on inequality. The fallthrough loads the date word
from RSP+0x34, passes 1 in ESI and calls 0x16290d0 via 0x64e0aa0.
The grace predicate uses the same date addition helper at +0x103.

The predicate reads the UTC clock before the lazy cell. Five references
resolve to 0x64f00f0 plus 16, 8, 0, 0 and 16 bytes. The initializer points
to 0x1567a40 and the duration constant at 0x4597f8 is 180.0. The three
comparisons use signed less-than followed by two unsigned below tests.
At 0x150b402 the caller can skip the check. Otherwise, a true result at
0x150b40a reaches the stack restoration at 0x150b91b through 0x150b418.
The earlier branch at 0x150b3fa reaches the same exit. This supports
an early return during startup. The meaning of the caller's flags is open.

## Comparison

The [build](build.py) compiles both parsers together in a temporary Rust
module using the dependencies from their existing locked builds.
Their standalone controls reproduce the same code but each call frame
program has four extra trailing zeros. The joint object has both functions
in one codegen unit. The grace predicate uses the earlier independent
harness. The [three selected frames](results.tsv) match all six fields
including the full call frame programs. Original crate boundaries and
compiler flags remain unknown.

[Replay](replay.py) checks 32 operands against the [placement evidence](../RE-001-node115-agy-foundation-relocation-fields/).
The date witness came from a linked executable. The object comparison
clears the two earlier displacements at +418 and +446 after checking
the original hash. For the address comparison at +0xfc, Capstone 5.0.7
reports a two-byte displacement. Encoding `66 39 05` and the instruction
end establish a four-byte RIP displacement at +0xff. A corruption test
changes its fourth byte. The grace build retains individual addends
for the lazy cell and date limit. All 1,693 placed bytes match without
masks. No caller or helper is credited as a new code match.

## Reproduce from the repository root

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-parse-grace
out=$(mktemp -d)
python3 -B "$p/build.py" "$out/fresh"
python3 -B "$p/replay.py" --objects "$out/fresh"
python3 -B "$p/replay.py"
PYTHONPATH=tests:tools python3 -B -m unittest -v tests/test_foundation_parse_grace_115.py tests/test_foundation_insert_rows_115.py tests/test_foundation_entry_frames_115.py tests/test_unwind_registry_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log](offline.log) includes compiler warnings, six Rust boundary
tests and the focused Python checks. Local path prefixes are abbreviated.

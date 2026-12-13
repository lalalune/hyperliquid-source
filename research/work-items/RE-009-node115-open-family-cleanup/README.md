# RE-009 · RocksDB open and column-family cleanup

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
This packet tests the 5,661-byte open helper at 0x3d5ed10, including
the error cleanup left unresolved by the
[owned open](../RE-009-node115-owned-native-open/README.md) rebuild.

## Static observations

The selected EVM caller clears R8D at 0x452487f before the call at
0x4524882. The [prior trace](../RE-009-node115-owned-native-open/README.md)
follows the zero count to 0x3d5f0af. The empty arm reaches 0x3d5f2c3,
which uses 0x64e6f90 → 0x5d33cb0 (rocksdb_open). The other arm is in
the same compiled generic helper. Its existence does not establish a
named family requirement for the EVM database.

The nonempty arm advances by 64 bytes and tests name length seven at
descriptor +0x38. The bytes read from the pointer at +0x30 are compared
as two overlapping words, `defa` and `ault`. A match jumps to 0x3d5f20e.
Exhaustion allocates seven bytes, stores both words at offsets 3 and 0
and constructs options via 0x64e6c58. The call at 0x3d5f21d collects
C strings. 0x3d5f652 calls rocksdb_open_column_families, and 0x3d5f6e0
tests the handles in eight-byte steps. A null handle branches to the
43-byte diagnostic at 0x7bd7da. The 30-byte null database message is
at 0x7bd805. No null native result was injected into a running process.

The two directory error paths at 0x3d5ef59 and 0x3d60046 pass a pointer
to RSP+0x20. 0x3d57fc0 loads the first word at +8 in its code. The
earlier 206-byte Rust destructor took the value directly, yielding MOV
instead of LEA at offsets 581 and 4,914 of open_cf. That negative
comparison remains in [the original records](../RE-009-node115-owned-native-open/records.json).
Here [the Rust fixture](open.rs) preserves a boxed metadata error and
indexes names returned by list_cf. Four codegen units for the fixture,
release ThinLTO and overflow checks reproduce the pointer-taking drop
and both calls. These are experimental build settings. They do not
identify the upstream profile or the caller's original Rust text.

## Cleanup ownership and comparison

| FDE | Meaning | Raw | Size |
| --- | --- | ---: | ---: |
| 0x3d5ed10 | rocksdb 0.21.0 open_cf | 5,172 | 5,661 |
| 0x3d5a400 | Descriptor with inlined option drops | 157 | 192 |
| 0x3d92f50 | Descriptor tail-calling 0x3d92480 | 32 | 44 |
| 0x3d95ba0 | Descriptor vector | 189 | 221 |
| 0x3d5bb40 | Descriptor vector | 191 | 221 |
| 0x3d53fc0 | Optional block options | 27 | 31 |
| 0x3d93cf0 | C string vector from 0x3dd6939 | 115 | 123 |
| 0x3d5a8d0 | C string vector from 0x3d602c4 | 115 | 123 |
| 0x5c40b70 | Name and handle vector from 0x5c40b63 | 127 | 136 |

Both descriptor loops release allocated names and destroy the options
pointer at +0x20, then call 0x3d92480 on retained options. Unwinding
continues with the remaining descriptors via 0x3d92f50. The C string
vector loops clear the first byte and free each allocation, then free
16-byte slots. 0x5c40b70 uses 32-byte pairs with a handle at +0x18,
released through 0x64e20a0 → 0x5d343c0.

The [verifier](verify_family.py) checks the full Rust FUNCs in the
linked build's saved objects, complete #115 FDEs, target instructions,
PLT, GOT, ELF imports, direct calls and data. The [records](records.json)
include all raw target bodies, comparison deltas and offsets into
[compiler output](rebuilt.hex). Four-byte PC32, PLT32 and GOTPCREL
operands alone are masked. Three PC32 fields have addends 10, 23 and
12 instead of −4, resolving to literal offsets 14, 27 and 16. The
panic location at 0x64c0f00 agrees on db_options.rs line 3065 column 13.
The path prefix and length differ and remain a data gap.

The nine new dependency windows total 6,752 bytes, 6,125 equal raw.
The checked 209-byte error drop already has a registry owner. Four
other reached Rust functions have different extents in this build,
at 0x37bee70, 0x3dc2360, 0x457d4d0 and 0x3901200. Their negative
results are retained alongside matching children. No transitive
identity, first-party byte credit, milestone change, C++ equivalence,
whole-ELF match or compatibility with real chain state is claimed.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0, Python 3.14.10 and Capstone
5.0.7. From the repository root with locked dependencies available offline,
run the following in each of two independent target directories.

```sh
a=research/work-items/RE-009-node115-open-family-cleanup
bash "$a/check.sh"
(cd "$a" && sha256sum --quiet -c MANIFEST.sha256)
```

Proof of change: Both builds produced identical release probes and
comparison records. All 672 one-byte redirects in masked operands were
detected. [The probe](probe.rs) checks missing directory metadata,
default-only creation, lock contention, persistence across reopen,
unexpected family rejection, an obstructing file and child path, and
embedded NUL rejection on disposable inputs. It exercises the empty
family arm, with a separate named family created as a negative control.

Runtime logs: [Offline builds, fixtures and comparisons](validation.txt).
Only the project-authored test programs ran.

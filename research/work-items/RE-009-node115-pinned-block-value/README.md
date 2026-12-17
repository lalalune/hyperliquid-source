# RE-009 · Block value pins and read errors

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `043140db1f03cf49f10d462436a5f385ad28abb3`.
All target addresses are ELF virtual addresses.

The [first read fixture](../RE-009-node115-native-block-reads/README.md)
found a 498-byte Rust wrapper against 576 bytes. The
[archive reader](../../../src/node115-db/archive-block/reader.rs)
links a different instance of rocksdb 0.21.0 through the
[admission build](../RE-009-node115-archive-admission/Cargo.lock).
Does its handling of an absent value, an empty pin and a native error
agree with the node?

## Observation

At 0x2698f77 the point reader calls 0x2a0d810. Read options are created
via 0x64e61a0. A null result branches to 0x2a0d8ed and allocates 152
bytes. The LEA at 0x2a0d904 references the full diagnostic at 0x602622.
Otherwise the instruction 48 8b 7b 30 at 0x2a0d861 loads the database
handle. The call at 0x2a0d87c uses 0x64e6f60 → 0x5d34e40.

* The error pointer at rsp+0x20 is tested before the pin. On error the
  wrapper measures the native string, converts it with from_utf8_lossy
  and copies the borrowed case into owned storage. 0x2a0d9bc frees the
  native error. Three words go to the caller at 0x2a0d9c2.
* With no error, 0x2a0d93f tests RAX. A null pointer yields tag zero,
  otherwise the tag is one and the pin goes to result +16. Both arms
  put INT64_MIN in the first word. After releasing the key allocation
  if present, 0x2a0d9ed destroys the options. The landing pad at
  0x2a0da43 calls 0x29edc80 on the options at rsp+0x40.
* At 0x2698fae the caller uses 0x64e61b0 → 0x5d35050. The instructions
  48 8b 57 08 and 48 8b 07 load the size and data pointer. The null
  input arm clears both registers. A present pin with length zero still
  reaches the decoder. Failure of a lookup and failure of decoding can
  produce the same absent result. The caller uses 0x64e61b8 to release
  the pin on success, rejection and unwind.

## Comparison

[Records](records.json) and [raw object bodies](rebuilt.hex) include the
point caller, selected by its live linked FUNC, and its actual children.
The [verifier](verify_pin.py) checks every operand against an instruction,
relocation and destination. For the Rust functions only four-byte PC32,
PLT32 and GOTPCREL fields with addend −4 are masked. The complete message,
GOT bindings, imports and unwind PLT name are checked separately.

| Target | Rust or C binding / node | Raw equal | Result |
| --- | ---: | ---: | --- |
| Point 0x2698f40 | 257 / 394 | — | Excluded |
| get_pinned 0x2a0d810 | 576 / 576 | 513 | New dependency |
| ReadOptions drop 0x29edc80 | 93 / 93 | 81 | Already covered |
| rocksdb_pinnableslice_value 0x5d35050 | 30 / 30 | 30 | New dependency |

The C accessor falls below the bulk vendor census's 32-byte search
threshold. This direct comparison follows the caller's actual slot,
checks one occurrence in the entire target and requires the same
unrelocated bytes in the rebuilt public binding and both live executables.
The [source rebuild](rebuild-slice.sh) verifies the locked package digest
before compiling rocksdb/db/c.cc from librocksdb-sys 0.11.0+8.1.1.
The complete linked libraries are cached artifacts. Only the isolated C
translation unit is independently recompiled by this check.

The two additions cover 606 dependency bytes, 543 raw. No new first-party
or component gate credit. Native error conversion and allocation failure
are checked statically. The fixture does not inject native failures. The
complete reader, decoder, database engine and linked image remain open.
The next comparison is the point reader's decode and error disposal path.

## Evidence

Change types: non-ui

Test results: Rust 1.95.0 with ThinLTO and overflow checks, GCC 13.3.0
for the C binding, GCC 16.2.1 for the [C control](pins.c), Python 3.14.10
and Capstone 5.0.7. Run from the repository root with the locked Cargo
cache, native static library directories and GCC 13 compiler configured.
The log gives the exact archive and compiler identities.

```sh
export PIN_CXX="$PWD/work/ubuntu-gcc13/bin/g++"
export ROCKSDB_LIB_DIR=$(realpath work/target/pr-merger-1-w2-rdb/release/build/librocksdb-sys-*/out)
export SNAPPY_LIB_DIR="$ROCKSDB_LIB_DIR" BZIP2_SYS_STATIC=0 TMPDIR=/dev/shm
p=research/work-items/RE-009-node115-pinned-block-value
bash "$p/check.sh"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

Proof of change: Both builds reproduced the Rust fixture, C test executable
and independent C object. Each passed 18 archive tests per profile, the
native archive probe and the missing, empty and retained binary pin
controls. All 699 single-byte mutations of the three matching functions
were rejected, including changes to the 76 relocation bytes.

Runtime logs: [Offline builds, controls and comparisons](validation.txt).
Only newly built fixtures ran. The node ELF was parsed statically.

The [stored diagnostic follow-up](../RE-009-node115-stored-archive-errors/README.md)
refreshes the native build and preserves the earlier measurements.
[Current reruns](../RE-009-node115-stored-archive-errors/validation.txt)
cover both build directories. The original logs above predate the change.

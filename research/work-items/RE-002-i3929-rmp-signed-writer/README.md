# RE-002 · MessagePack signed integer writer at 0x4e38270

Issue #3929, foundation, vendored-crates. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static ELF reads only. Addresses are original virtual addresses.

## Identifying the writer

The 1,115-byte FDE is reached from three independently registered
functions. The verifier decodes each caller from its start and checks
the call at the specified instruction boundary.

| Caller | Call site | Registry context |
| --- | --- | --- |
| 0x4d7f960 | 0x4d7fafb | Vault user-state record |
| 0x5102600 | 0x5102630 | serde_json Number |
| 0x51a3200 | 0x51a33cc | UpdateIsolatedMarginAction |

The function emits signed integer markers d0 through d3. It rotates
the 16-bit value and byte-swaps the 32-bit and 64-bit values for
big-endian output. The positive path compares against 128, 256 and
65536 and calls the marker and unsigned writers. The different
callers support treating this as a shared dependency.

The [Vec probe](../RE-005-i3912-vec-vote-rmp/README.md) supplies the
manifest, lockfile and Rust source. This build uses 16 final codegen
units, opt-level 2, argpromotion and ThinLTO. The selected object
function is rmp 0.8.14 write_sint. Crate version here describes the
probe. The exact original dependency versions remain unknown.

## Fourteen PLT32 fields

Each field must be a zero-filled four-byte compiler relocation with
addend -4. The target call instruction and signed displacement must
both resolve to the recorded destination.

| Target | Probe role | Probe / node bytes | Check |
| --- | --- | --- | --- |
| 0x5b2c010 | Vec extend_from_slice | 106 / 106 | complete relocation comparison |
| 0x57cde80 | write_marker | 102 / 102 | complete relocation comparison |
| 0x57d03d0 | write_u8 | 147 / 145 | registered role |
| 0x57d0470 | write_u16 | 156 / 154 | registered role |
| 0x57d06b0 | write_u32 | 153 / 151 | registered role |
| 0x57d0a80 | write_u64 | 161 / 159 | registered role |
| 0x5963a10 | RawVec reserve helper | 127 / 142 | registered role, eight sites |

The existing label at 0x5b2c010 uses a bytes buffer trait name. Equal
code outside relocations supports the Vec extension implementation
without identifying the unique source spelling. The unsigned targets
are independently registered under rmp 0.8.15. The five different
helper extents remain explicit in records.json. No helper receives
additional credit.

One complete window, zero raw-equal functions, one relocation-qualified
match and zero unmatched. Of 1,115 bytes, 1,073 agree raw. All 1,059
bytes outside the fields agree. Flipping any one byte must fail the
comparison or change a checked destination. No whole-module or gate
result is inferred.

## Replay

From repository root with the pinned node, make fde-index, Python
Capstone and Rust 1.95.0 with x86_64-unknown-linux-gnu installed, run

    p=research/work-items/RE-002-i3929-rmp-signed-writer
    python3 "$p/verify.py" > /tmp/rmp-signed.log
    cmp /tmp/rmp-signed.log "$p/offline.log"
    python3 -m unittest discover -s tests -p test_rmp_signed_writer_115.py
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The temporary build is locked and offline. The optional --emit flag
regenerates the compiler archive, record, shard and registry index.

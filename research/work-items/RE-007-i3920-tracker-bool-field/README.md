# RE-007 · MessagePack boolean field in the DEX key tracker

Issue #3920, dex-registry, vendored-crates. Static reads of Linux x86-64
hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
All node addresses are ELF virtual addresses.

## From a caller to its field writer

The [key tracker record](../RE-007-node115-dex-registry-rmp-key-tracker/README.md)
already covers the owned Vec encoder at 0x4207ed0. Its operand list names
a 267-byte SerializeStruct::serialize_field destination. This study covers
only that callee. The caller hash, boundary and both operands are checked
against the earlier records and the ELF. The LEA at 0x42081b6 points to
the single byte c at 0x7c8a32. ECX is one at the call at 0x42081ca.
The signed operand reaches 0x4309810.

The callee tests the named flag at +0x1b in the serializer. The jump at
function offset 18 skips the key when names are disabled. Otherwise the
function appends 0xa1 and one byte from the key pointer. At offset 86
it combines the boolean with 0xc2, selecting the MessagePack false or
true marker. It calls Marker::to_u8 at 0x3d52310. The three slow paths
all call RawVecInner reserve at 0x43bd910. Both destinations have
independent registry entries. No business meaning for c is inferred.

## Compiler evidence

The probe uses rmp-serde 1.3.0 with a boolean record, two Action
serialization entry points and a Vec<u64> reserve consumer to keep
other monomorphs live. The record is a code generation input. The
compiler symbol is selected by SerializeStruct trait method and full
extent. The tracker supplies the target attribution. No identity of the
original Rust source type or compiler symbol hash is claimed. The parent
archive is reused as evidence without rebuilding its separate crate.

One complete FDE and one Rust function, zero raw-equal, one match
outside relocation fields, zero unmatched. 254 of 267 bytes agree raw,
including three bytes in the four PLT32 operands. All 251 non-field bytes
agree. Every byte is flipped separately and must fail either comparison
or the independent destination check. No captured code was executed.

## Reproduction

Use the pinned node, make fde-index, Python Capstone and Rust 1.95.0
with x86_64-unknown-linux-gnu installed. From repository root run

    p=research/work-items/RE-007-i3920-tracker-bool-field
    python3 "$p/verify.py" > /tmp/tracker-bool.log
    cmp /tmp/tracker-bool.log "$p/offline.log"
    python3 -m unittest discover -s tests -p test_tracker_bool_field_115.py
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The build uses locked offline dependencies and a temporary directory.
The optional --emit flag regenerates the archive, record, shard and index.

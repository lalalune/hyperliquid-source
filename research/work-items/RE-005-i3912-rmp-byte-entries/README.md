# RE-005 · MessagePack byte entries under tagged serializers

Issue #3912. Foundation, vendored-crates. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static reads only. Addresses are ELF virtual addresses.

## Which copies survive a callee check?

Each caller below is a TaggedSerializer in the
[RE-010 comparison](../RE-010-alt-action-serializers/comparison.json).
Its second entry call has a serialize_entry relocation. We decode that call
in the node and compare the complete destination FDE to a Rust object function.

| Caller | Call | Destination | Probe | Decision |
| --- | --- | --- | --- | --- |
| 0x2618300 | 0x2618396 | 0x227fec0 | owned | canonical |
| 0x5130220 | 0x51302b6 | 0x530b290 | owned | reused, four displacement-only callees |
| 0x2617f80 | 0x2618039 | 0x22840b0 | borrowed | canonical |
| 0x5130030 | 0x51300da | 0x530fbd0 | borrowed | excluded, two different callees |

The independent probes use the repository's Action model to instantiate
serde_core SerializeMap::serialize_entry for a string and a u8 via the
jj wrapper. Its literal and value relocation select the compiler symbol.
The keys and original payloads of the node callers remain unknown. No
Action attribution or specific original writer type is claimed.

The two symbols have identical unlinked bytes and different relocation
graphs. Serializer::new(Vec::new()).with_struct_map() uses the same
write_str twice and the same write_uint twice. write_named with a
borrowed vector uses distinct writers in each pair. Each target must
preserve that equality pattern. The labels of all four destinations
are checked against [RE-002](../RE-002-node115-rmp-encode-link/README.md).
These checks establish writer families, without reproducing all nested
writer bodies or identifying crate versions from the calls.

The [reuse audit](../RE-005-node115-reuse-callee-audit/README.md)
compares each copy to the lowest address for its symbol. At 0x530fbd0
the callees at relocation offsets 48 and 129 differ in extent from
their counterparts (1201 vs 1184 and 405 vs 658 bytes). Its entry
body passes the relocation comparison, so the callee test matters.
The two remaining references in every entry resolve to a source
location pointing at rmp-serde/src/encode.rs and the overflow panic
slot 0x64df520. All six destinations are checked independently.

Three 268-byte windows contribute 804 bytes. 744 match raw, all 732
outside the 18 relocation fields match. No raw-equal function. The
archive repeats the compiler bytes for each record. Every byte is
flipped individually to check mask boundaries and operand detection.

## Replay from repository root

Use the pinned node, make fde-index, Python with Capstone, and Rust
1.95.0 with x86_64-unknown-linux-gnu installed. Each probe gets an
empty build directory, locked offline dependencies, ThinLTO, two final
codegen units and argpromotion. As in the tagged vote probe, build.py
marks write_map_len inline(never) in a temporary rmp copy only.

    p=research/work-items/RE-005-i3912-rmp-byte-entries
    python3 "$p/verify.py" > /tmp/rmp-byte-entries.log
    cmp /tmp/rmp-byte-entries.log "$p/offline.log"
    python3 -m unittest discover -s tests -p test_rmp_byte_entries_115.py
    python3 tools/byte_window_overlaps.py

The optional --emit flag writes the archive, records, shard and index.

# RE-009 · state writer with inlined collections: six copies, three rmp wrappers and five helpers matched

Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured executable is only read statically. No gate changes.

## Result (offline.log, records.json)

Fourteen functions, 12,446 bytes, relocation-qualified: every byte outside relocation fields is equal.

| node | bytes | compiled function | credit |
| --- | ---: | --- | --- |
| 0x26a4290 | 1,752 | write_value of (u64, &map), 80-byte rows | info-api |
| 0x26a5890, 0x26a5f70 | 1,752 each | write_value of (u64, &map), 96-byte rows | info-api |
| 0x26a4970 | 1,181 | write_value of &map, 80-byte rows | info-api |
| 0x26a5100, 0x26a6650 | 1,181 each | write_value of &map, 96-byte rows | info-api |
| 0x2299b30, 0x2299e60 | 805 each | rmp_serde write_named of (u64, &map), 96-byte rows | dependency |
| 0x229a190 | 805 | rmp_serde write_named of (u64, &map), 80-byte rows | dependency |
| 0x4da9a30 | 219 | Serialize for the map | foundation |
| 0x4da94e0, 0x4daa150 | 233 each | Serialize for the map | none, already registered (node115-dcopy-*) |
| 0x25829a0 | 477 | collect_seq of u64 into compact JSON | dependency |
| 0x50f0690 | 70 | drop glue of rmp_serde encode::Error | none, already registered (node115-xcopy-50f0690) |

The comparison is the one of RE-009-node115-abci-config-readers/harness.py: object files before linking,
literals equal by content, calls and data mapped one to one, and a census over every FDE of the same size.
Eleven of the fourteen windows, 11,910 bytes, are newly registered. The other three were already registered.

## What fixed the source

- The writer is the generic of RE-009-node115-abci-state-writer-copies. Here the value serializer is
  inlined, so the value type is visible in the writer.
- The value is either a reference to a small ordered map (ring buffer or tree) or a pair of a u64 and
  a reference to such a reference. Row strides are 96 and 80 bytes.
- The map iterator is a newtype over a two-state enum, and iter() builds the enum first and wraps it
  afterwards. Wrapping in each match arm gives 1,213 and 1,780 bytes.
- itoa is 1.0.11 (write returns a pointer and a length). Its u64 write must stay out of line as in the
  node (0x26d4420), which needs a second integer user in the same unit. Without it the pair writers are
  1,686 bytes.

variants.py rebuilds the controls for the last two points and for the extra reference; its output is the
last part of offline.log.

## Inferences

- Credit of the six writers to info-api follows their callers, the L4 order producers (0x22b6490,
  0x22b6cd0, 0x22b7510, 0x22b7d50) and the L4 snapshot wrappers (0x273bb10, 0x273bd20), which are
  registered there.
- The key and value types of the rows are stand-ins with the observed stride.

## Limits

- The element serializers (collect_seq over the map rows) do not match, because their row types are
  stand-ins. They stay external calls in the compared bodies.
- ensure_parent and write_bytes are stand-ins for 0x15020f0 and 0x15024a0.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-collection-state-writers/check.py --out SCRATCH_DIR
    python3 research/work-items/RE-009-node115-abci-collection-state-writers/variants.py --out SCRATCH_DIR
    python3 -m unittest tests/test_abci_config_readers_115.py

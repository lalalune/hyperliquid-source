# RE-001 · base file reader for AbciStateDe: two copies match

Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured executable is only read statically. No gate changes.

## Result (offline.log, records.json)

Two functions, 1,592 bytes. In both, all 700 bytes outside relocation fields are equal
(709 of 796 raw-equal).

| node | bytes | compiled function |
| --- | ---: | --- |
| 0x26a3610 | 796 | read_from_file::<AbciStateDe> |
| 0x422e410 | 796 | read_from_file::<AbciStateDe>, second copy |

The bodies come from rustc object files before linking. The comparison and binding rules are those of
RE-009-node115-abci-config-readers, whose harness.py this packet imports unchanged: literals must be equal
byte for byte, and calls and other data must map one to one. The census over every FDE of 796 bytes
returns exactly these two addresses.

## Source

probe/ is the RE-009 probe with one more instantiation in app/src/main.rs: AbciStateDe, a struct with one
field `exchange: Box<Snapshot>`. The generic read_from_file in probe/fu is unchanged. The probe also still
reproduces the three RE-009 bodies (census lines in offline.log). Those are not credited here.

## Observations (obs.py, offline.log)

- The JSON visitor 0x1f3d760, reached through serde_json::from_str 0x1d74270 from both readers, reports
  `struct AbciStateDe with 1 element` and compares one 8-byte field name, `exchange`.
- The MessagePack decoder result has Ok tag 9 and a one-word value. The reader returns its result in two
  registers (tag, word), so the value is 8 bytes.
- Callers (work notes, not in the log): 0x26a3610 from 0x2adceef and 0x2cc1249 (both unregistered;
  0x2adceb9 builds the ABCI state data path first). 0x422e410 from abci_state_load_and_init 0x3c13520,
  the ABCI restore unwrap 0x564a680, 0x2ae4f0b and 0x2cdf007.

## Inferences

- A plain `Box<Snapshot>` value type gave a 1,015-byte reader in a first build (not kept in the log),
  because Box::deserialize is then inlined into the reader. With the single-field struct the box is
  made inside the visitor, the reader calls the MessagePack decoder once, and it matches.
- The windows are credited to foundation, like the RE-009 instances: the generic is the base crate file
  reader. The value type belongs to the ABCI state loader.

## Limits

- Snapshot (the boxed type) is a stand-in. Only the route (one boxed field) is fixed by the compared code.
- expand and is_file are stand-ins, as in RE-009. The decoders 0x1b44f30, 0x1d74270 and 0x1f3d760 are
  not compared here.

## Reproduce

    python3 -B research/work-items/RE-001-node115-foundation-boxed-file-reader/check.py --out SCRATCH_DIR
    python3 -B research/work-items/RE-001-node115-foundation-boxed-file-reader/obs.py
    python3 -m unittest tests/test_foundation_boxed_file_reader_115.py

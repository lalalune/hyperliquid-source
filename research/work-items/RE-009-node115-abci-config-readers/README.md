# RE-009 · base file reader: three instantiations, six copies and four closures matched

Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured executable is only read statically. No gate changes.

## Result (offline.log, records.json)

Ten functions, 5,968 bytes, relocation-qualified: every byte outside relocation fields is equal.

| node | bytes | compiled function |
| --- | ---: | --- |
| 0x26a3270, 0x50dc030 | 919 each | read_from_file for a 56-byte value |
| 0x26a3930, 0x50db930 | 896 each | read_from_file for a 40-byte value |
| 0x26a3cb0, 0x50dc3d0 | 875 each | read_from_file for FirewallIps (32 bytes) |
| 0x26a4020 | 160 | rmp_from_slice failure closure |
| 0x26a40c0 | 115 | read failure closure |
| 0x26a4140 | 115 | read_to_string failure closure |
| 0x26a41c0 | 198 | serde_json::from_str failure closure |

The bodies come from rustc object files before linking, so every masked field is a relocation emitted by
rustc. harness.py resolves each field in the node. Literals must be equal byte for byte (the missing file
template, the single-argument template, rmp and the four failure templates). The 7-entry jump table of
0x26a4020 must have equal targets. Calls and other data must map one to one. The census over every FDE of
the same size returns exactly the listed addresses plus the second closure set, which is already
registered (0x50dd470, 0x50dd4f0, 0x50dd570, 0x50dd610) and not credited here.

## Source

The generic was recovered in RE-012-node115-ip-config-reader for another value type. This packet reuses
that form (expand, is_file, extension test, MessagePack with depth 32 or JSON) and adds three layouts.
Only the value type differs between the three sizes.

## Observations

- Both FirewallIps copies pass an 11-byte name to their MessagePack decoder. In 0x26a3cb0 it reads
  FirewallIps, so the type is a newtype struct read through deserialize_newtype_struct.
- The error marker of the result is 0x8000000000000000 for the 56-byte value and 0x8000000000000001 for
  the other two. The first has a capacity in its first word, the others a two-state enum.
- 0x2c7e4d0, the caller of 0x26a3930, loads a Location in base/src/file_mod_time_tracker.rs.
- 0x2c7ee90, the caller of 0x26a3270, formats a path ending in /hyperliquid_data/node_config.json.
- 0x2c7f100, a caller of 0x26a3cb0, uses the tag firewall_ips and the template /file_mod_time_tracker/.

## Inferences

- The four closures 0x26a4020, 0x26a40c0, 0x26a4140 and 0x26a41c0 (588 bytes) were already registered, as
  exact copies (node115-dcopy-*). Six windows, 5,380 bytes, are newly registered from this packet.
- The windows are credited to foundation: the generic is base crate code reached through the base file
  modification tracker.
- Field names and the split of the 56 and 40 bytes into fields are stand-ins. Only size, first-word niche
  and the newtype decoding route are fixed by the compared code.

## Limits

- expand and is_file are stand-ins; their bodies are other windows. The value decoders are not compared.
- Two groups of copies exist. The probe builds one group and compares it with both.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-config-readers/check.py --out SCRATCH_DIR
    python3 -m unittest tests/test_abci_config_readers_115.py

The first command needs rustc 1.95.0 and the crates pinned by probe/Cargo.lock. It requires the committed
bodies.bin and records.json to be reproduced. The test needs no compiler.

# RE-008 · EpochState and both ValidatorState MessagePack writers

Issue #3928, staking slice A, bx_wcpz3wf6_agent-2. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All three were unregistered on 0c37eee980. The question is whether the
two records with different ValidatorState keys also have distinct map
value encoders. Static analysis only. All addresses are ELF VAs.

## Observations

| Rust entry | Complete .eh_frame range | Calling instruction | Raw equal | Equal outside RELA |
|---|---|---|---:|---:|
| state | 0x2c79870..0x2c79a77 | 0x22647c2 | 487/519 | 487/487 |
| validator | 0x276c9d0..0x276cc24 | 0x22421e8 | 544/596 | 544/544 |
| epoch | 0x276c110..0x276c32f | 0x22011c2 | 511/543 | 511/511 |

At 0x2c79904 the two-field writer reads the unsigned total_delegated
at +32. For delegator_to_epoch_delegation it constructs a tree or ring
iterator at a 48-byte ring stride. Its call at 0x2c79a39 reaches
0x225e030. The latter calls 0x2297f40 at 0x225e310 and the
[EpochDelegation writer](../RE-008-i3928-staking-rmp-low/README.md)
at 0x225e3e8. The key encoder passes output length 42, input length
20 and trim=false at 0x229802b..0x2298038.

The three-field writer uses 32-byte rows for delegations. At 0x276cb2f
it calls 0x22367f0, which calls the same key helper at 0x2236ac1.
The next call at 0x2236ad8 passes a word to 0x22944d0, which calls
write_uint at 0x22945a5. The hot_user and cold_user fields at +32 and
+52 both use the Address literal and 0x2277b70.

EpochState writes validator_states via 0x2241e30 at 0x276c27a.
The row stride is 104. The key helper at 0x2297870 formats 32 bytes
with a 66-byte buffer and trim=false. The value call at 0x22421e8
reaches the three-field writer above. In Rust, the public validator
wrapper now forwards to its serde implementation. The verifier follows
that object relocation and checks that the same symbol is called by the
epoch sequence encoder. The wrapper receives no credit. The validator and state sections retain the same bytes as in the two-writer build.

At 0x276c2cc the start_time field at +32 goes to 0x227e960, where
0x64e1158 and 0x64e1160 resolve to the date and time formatters.
Between them 0x227e9d1 supplies ASCII T to write_char. The verifier
checks the GOT, separator, vtable entry and write_str call against the
[earlier formatter trace](../RE-007-node115-hip3-record-source/README.md).
The source uses chrono 0.4.38 NaiveDateTime for this observed format.
Chrono's existing bench feature warning remains in the log.

## Interpretation and limits

The [field visitors](../RE-008-node115-staking-state-field-visitors/README.md)
and [decoder models](../RE-008-alt-staking-decoders/harness/l/src/lib.rs)
support the two names. EpochValidator distinguishes the three-field
record here. The map iterator adapts the repository's MIT
[wave 12 model](../RE-009-i3923-abci-rmp-serde-wave12/abci_rmp_harness/base_l1map/src/lib.rs)
to collect_seq. The hex helper and ELF extractor are shared with the
EpochDelegation packet. These Rust types model serialization only.
The two delegation collect_seq specializations are distinguished in the objects by
their EpochDelegation serializer references and in the target by the
key and value edges above. No credit for the callees, CFI, data outside
the referenced literals, original build graph or full identity. The sequence bodies themselves still need comparison.

## Evidence

Change types: non-ui

Test results: Rust 1.95.0 on Linux x86-64, Python 3.12 and pyelftools 0.33.
Three wire tests cover small and tree storage, a wrapped ring, empty
delegations, distinct address roles and a leap-day timestamp with milliseconds. Two clean release builds agree.
From the repository root run

```sh
p=research/work-items/RE-008-i3928-staking-validator-rmp
CARGO_TARGET_DIR=$PWD/work/3928b/target cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B "$p/verify.py" --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [records.json](records.json) gives all differences and
destinations for the untouched object sections in [bodies.bin](bodies.bin).
All three windows qualify, zero raw-equal. Only 29 four-byte PC32 and
PLT32 fields are excluded. The verifier checks a bijection across all three
writers, every literal, and all calls. There are no jump tables.

Runtime logs: [offline.log](offline.log) records the tests and controls.
The stock locked rmp-serde 1.3.0 source gives the correct lengths but
compares the named flag with zero using JE. Node #115 uses one and JNE
at the map field. In a temporary copy only, the verifier spells the
SerializeStruct field guard as `u8::from(self.se.config.is_named) == 1`.
The two expressions agree on both Rust bool values. This is a source
variant for code generation, with no change to imported sources. The
stock build differs at offsets 180 and 181 for state, 115 and 116 for validator, and 121 and 122 for epoch.
Both use opt-level 3, 16 codegen units, checked overflow, PIE and LLVM
import-instr-limit=45. Renaming each first key with a case change preserves the code and fails the literal check. Opcode and individual destination corruptions also fail.

# RE-004 #3908 — indexed batch asset keys

Assets, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 711c6fc37b77dabbcd5fa4e73cdc2c156ca27880. MIT implementation in
src/node115-spot-scalar-conversions/src/indexed.rs and lib.rs.

## Reproduce

From root run
`bash research/work-items/RE-004-node115-spot-amount-batch-handoff/indexed-key/replay.sh`.
See offline.log for tool versions, input and output hashes, Cargo.lock,
FDEs and bytes. Default Rust linker, edition 2024, opt 0 and 3.
Only static ELF analysis and independently built Rust run.

## Evidence

Change types: non-ui
Proof of change: before.log records the singleton restriction. The new
indexed_asset_key resolves both tables before using the existing key formatter.
Runtime logs: offline.log and before.log. Initial make doctor and verify passed.
The base catalogue check flagged the unrelated root README.
Test results: 4100/4100 per build including malformed table policy tests.
Prior pair and scalar replays and four Cargo tests passed.

ELF VAs, text offset VA minus 4096. See ../pair-key for the incoming
0x2a80d47 call and fallback formatting. Full FDEs decoded here.
In 0x3c087b0 the multi-row arms call 0x47172c0 with seeds +56/+64
relative to each table and the base or linked ID. The table bases
are 144 bytes apart. Direct calls 0x3c08802 and 0x3c0887f select
0x3ed2180 and 0x3ed2280. Both return presence in AL bit zero and
index in RDX. The latter probes offset 152 in 160-byte rows, while
the first probes offset 8 in 24-byte rows. The caller reads value
+16 then compares +24 before +56. A first miss bypasses the second
probe. Both misses preserve the pair key.

## Implementation and comparison

The shared MIT node115-u64-key-hash implementation and frozen
RE-014-u64-key-hash-115 return words bind the hash and writer for
fresh eight-byte inputs. The static oracle uses decoded strides, key
offsets, group widths and shifts, synthetic native-layout memory,
reverse bucket words and bit masks. Rust uses projected rows and
iterates lanes. Only 0xff ends the search after all candidate bits.
TZCNT and clearing the low bit give increasing lane order. ADD of 16
to the stride before adding it to the cursor implies triangular offsets.
A linear mutant initially survived because it eventually found the same
group. An empty group at offset 32 now detects 660 mismatches per build.
41 frozen vectors cross ten modes per table, including collisions,
deleted lanes, wrap, bounds stops and a cycle.

## Results and limitations

Assumes power-of-two bucket count, supplied mirror and valid pointers.
RowIndex models the bounds stop without reproducing panic machinery.
InvalidTable on an exhausted cycle is a projection safeguard. Native
overflow, malformed pointers, allocation, table construction and
concurrent mutation remain outside scope. No target execution, byte
comparison, masks, registration or gate. Next trace remaining output
fields of 0x2a80cb0 alongside the resolved key.

# RE-005 #3917 bridge invalidation unwind data identity

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Build base cc18e95954602fb2b01e1c4c3182647fe8b787ce, checked again on
be3c5ddf20fc79839b15035797445c70e3292152 with unchanged pinned inputs.

## Reproduce

From repository root run the following with Python 3.12 assertions enabled,
Rust 1.95.0, GNU build tools and the vendored dependencies of the MIT
RE-009-i3923-bridge-message-token-fold-115 harness. No captured execution.

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout/invalidation-unwind-tables
bash "$d/run.sh" >work/bridge-unwind-replay.log
cmp "$d/offline.log" work/bridge-unwind-replay.log
~~~

Two independent Cargo release directories, locked offline ThinLTO,
two codegen units, saved objects and v0 symbols. The recorded comparison
was run separately on both saved builds after the script moved during
publication of the preceding packet. The script combines these steps.

## Evidence

Change types: non-ui
Test results: Both builds matched 100/100 raw exception bytes plus 279/312 raw and 312/312 placed frame bytes. Every changed call table, frame instruction and each of nine incorrect field placements failed equality.
Proof of change: Previous comparisons cover code. These six data ranges connect the actual invalidation fold and partial vector cleanup to compiler exception dispatch and saved-register metadata.
Runtime logs: [Object and target bytes, call edges, field values and controls](offline.log).

Controller candidates in ELF VAs, sizes decimal. No overlap found in
the byte and data registry data_windows on the checked revision.

| Function | .gcc_except_table start | Size | .eh_frame start | Size |
| --- | --- | ---: | --- | ---: |
| Fold 0x3d3a240 | 0x304950 | 20 | 0x125a658 | 104 |
| Vector drop 0x3d93f40 | 0x30a154 | 28 | 0x12677b4 | 104 |
| Token drop 0x3d8fae0 | 0x309c04 | 52 | 0x1266d5c | 104 |

The call at 0x3da7cf4 reaches the fold. Its caller cleanup at 0x3da7d24
calls vector drop. The calls at 0x3d93f6d and 0x3d93fcd both select token
drop. See sibling invalidation-unwind-cleanup for the conditional replay.
Names describe reconstructed types. Shared drop helpers may already have
other code owners. No reassignment or duplicate text credit requested.

For each compiler function the PC32 section relocation locates its FDE
and the second PC32 relocation selects the complete LSDA section.
The target FDE supplies the comparison coordinates including LSDA address.
The caller supplies shared CIE VA 0x103d604. Compute the backward CIE
distance at +4 and signed PC-relative code and LSDA offsets at +8
and +17. All remaining bytes including 83 frame instruction and padding
bytes per record compare directly. No masks. This tests placement at
known addresses, without predicting linker order or proving CIE identity.

## Limits

The log retains complete text and mismatches for attribution. Differences
are confined to object relocation fields, whose destinations are only
partially checked here. The same harness v_from caller is 285 bytes
against 283 and excluded. No claim of full binary, personality routine,
runtime unwind or bridge identity. No gate requested. Next compare
the recursive token drop jump table and resolve its text relocations.

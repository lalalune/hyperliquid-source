# RE-011 · #3917 · Bridge2 state serializers

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `4d2f575c2`. Can one Rust field order reproduce the three parent
FDEs from the [bridge closure inventory](../RE-011-node115-bridge-closure/)?

## Direct observations

All three functions emit a 15-element map or array selected by writer
+11. The header tests zero. Inline key paths compare with one. Both
header helpers write a stack result and the string writer returns two
words. Each checks tag 2. A completed field is tested against
0x8000000000000004. Failure stops emission and propagates the payload.
There are 22 direct calls per body, including both header alternatives.

| State offset | Field order | Call shape |
| --- | --- | --- |
| 0x18 | eth_id_to_deposit_votes | Inline name then state reference and writer |
| 0x160 | finished_deposits_data | Inline name then a 72-byte iterator argument with 104-byte flat stride |
| 0x60, 0x1c0, 0x180 | dvp, dvpd, dvs | Inline names. dvpd passes XMM0. |
| 0x1d8, 0x80, 0xb8 | lfd, withdrawal_signatures, withdrawal_finalized_votes | Outlined fields |
| 0x1a0, 0xf0, 0x128 | finished_withdrawal_to_time, validator_set_signatures, validator_set_finalized_votes | Outlined fields |
| 0x1c8, 0x1d0 | bal, last_pruned_deposit_block_number | Two unsigned words |
| 0x1e4, 0 | oaw, r | DWORD load then base reference |

[Batch 11](../RE-011-node115-bridge-identity-batch-11/),
[batch 12](../RE-011-node115-bridge-identity-batch-12/) and
[batch 13](../RE-011-node115-bridge-identity-batch-13/) cover
specialized callees. No child is included in these parent extents.

## Reconstruction and limits

[serialize_state](../../../src/bridge/src/serialize.rs) takes a typed
writer and selects the header and field order. The
[offline test](../../../src/bridge/tests/serialize.rs) checks every
failure prefix and both success paths. The [probe](probe.rs) models
borrowed storage and uses external call boundaries with the repository's
vendored rmp 0.8.15 and rmp-serde 1.3.0 result types. The previously
observed size and alignment constrain the opaque slots. The 104-byte
split, Cell around the floating value and exact Rust types are modeling
choices. Cell keeps the float load after the fallible key call. A plain
f64 probe hoisted it and spilled the register. A boolean models valid
modes. This does not assign Rust semantics to invalid boolean bytes.

| VA | Probe feature | Bytes | Raw equal | Outside RELA | Distinction |
| --- | --- | ---: | ---: | ---: | --- |
| 0x44d2370 | default | 1066 | 960 | 950 | dvpd uses a stack field result |
| 0x5afb950 | direct-float | 1076 | 971 | 960 | dvpd returns the writer result in registers |
| 0x291e600 | general-pruned | 1088 | 980 | 968 | Direct float plus explicit 32-byte pruned field key |

[Records](records.json) retain the unlinked compiler comparison and every
observed destination. All 2,878 non-relocation bytes match. Only the
66 PLT32 calls and 22 PC32 literal operands (352 bytes) are masked.
[Verification](verify.py) checks call opcodes, destination FDE starts,
literal bytes, symbol extents and actual frame bounds. Each of 88
omitted masks and 24 instruction mutations fails. The 319 unequal
bytes remain open. The observed targets are not independent placement
predictions. Nested implementations, original types, linker placement
and the complete component denominator remain outside this result.
No raw identity or gate change.

## Offline replay

Rust 1.95.0, opt-level 3, checked overflow, one codegen unit. Python
3.12.3 and GNU objdump 2.42. No node or probe execution.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-14
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x44d2370 --stop-address=0x44d279a artifacts/node/115/hl-node
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
make reproduce
make catalogue
make verify test catalogue-check
```

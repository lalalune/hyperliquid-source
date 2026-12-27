# Spot-fill receiver and conditional fee list, node #115

Review of the open fee identity gate after 33e378f808. Linux x86-64 node
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static inspection only. No change to the ownership tables, function
lists, byte registry or gates.

## Receiver at 0x3c10000

**Proposed R4 ruling: risk, probable.** The writer uses three fields of
SpotClearinghouse through one receiver. The separate fee-distribution
argument does not account for those accesses. The evidence is in the
writer's operands, not its neighbors or the fact that it handles fees.

1. The reader at 0x31b5450 passes the 41-byte derive description
   `struct SpotClearinghouse with 14 elements` through 0x6464940.
   The same function references the keys below. The serializer at
   0x3bfd020 pairs the same three keys with field addresses in one
   object. Its first argument is saved in RBX.
2. The writer saves its first argument at [rsp] at +0x5e. A forward
   intersection of incoming register facts checks that RBP holds this
   same argument at the two map accesses and at both map seed reads.
   It follows ordinary direct branches, assumes the SysV call convention
   and no writes through unobserved aliases of the local spill, and
   excludes exception edges. It treats the final unwind call as terminal.
3. The fourth argument is stored at [rsp+0x50] at +0x11. The writer
   reloads that slot for the fee distributor at +0xbc9. This is separate
   from the first-argument spill.
4. The SpotClearinghouse row in
   [type-owners.tsv](../RE-001-node115-function-owners/type-owners.tsv)
   cites `l1/src/spot_clearinghouse/spot_clearinghouse.rs`. The component
   rules assign that module to risk. The nominal receiver and method
   boundary are inferred. The tentative R4 ruling supersedes a weak
   R7 lead only if accepted by maintainers.

| Field | Serializer instruction | Offset | Writer instruction |
| --- | --- | ---: | --- |
| meta | 0x3bfd08f | 0x10 | 0x3c10047 |
| user_states | 0x3bfd0d7 | 0x370 | 0x3c10c62 |
| daily_exchange_scaled_and_raw_vlms | 0x3bfd105 | 0x4d0 | 0x3c110ae |

The fields also agree with the independently compiled layout in
[spot volume](../RE-004-i3913-fees-spot-volume/README.md).
The serializer, rather than a type name inferred from the volume code,
provides the labels. A free helper taking the same receiver would
produce the same accesses. A unique Rust source signature is not proved.

## Scope calculation

The three 25-byte expecting functions at 0x292d890, 0x3c4d570 and
0x5616c70 pass the exact 21-byte text `struct UserTokenState` and
tail-jump to the formatter. R1 therefore has a direct type witness.
Their fee assignment depends on the current T3 reading of UserTokenState,
which differs from the older type-owners table. See the
[scope audit](../RE-001-node115-identity-gate-scopes/README.md).

The calculation starts with the 488 pinned functions (728,731 bytes).
Remove 24 other owners and the one proposed risk writer (16,863 bytes
in total). Add the 11 published missing functions (23,368 bytes) and
the three expecting functions (75 bytes). The result is **477 functions,
735,311 bytes** under those assumptions. This is a scenario only.

The pinned list still includes 432 entries with no published answer and
15 weak assignments. A full search for omitted types, review of incoming
and outgoing ownership, rebuild of the inventories and renewed data,
callee and unwind measurements are outstanding. No identity closure follows.

## Replay

From the repository root with the pinned node and test dependencies:

```sh
python3 -B research/work-items/RE-004-i3913-spot-owner-115/check.py
python3 -B tools/run_tests.py tests --only tests/test_spot_owner_115.py
```

## Scope note

The R4 proposal uses direct field observations, not caller ownership.
The three UserTokenState additions follow the provisional reading in
the scope review. The calculation assumes both that reading and the
spot receiver ruling. It is not a claim that a foreign row alone opens
an identity gate. Unanswered ownership and missing functions still
require separate review under the current rules.

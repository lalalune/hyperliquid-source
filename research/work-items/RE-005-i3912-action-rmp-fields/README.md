# RE-005 · #3912 · Resolving the last MessagePack Action calls

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

- Change types: non-ui
- Test results: [Offline command output](validation.txt) for base `76617aac9a858e72533397ce3ea48051bebc2abd` with this packet and the retained-candidate replay changes. The 60 focused tests, 101 action-wire Rust tests, eight alternate serializer tests and action-wire Clippy passed. Both inventories reproduced. This is a scoped result. A separate earlier repository-wide run had failures.
- Proof of change: [Six complete FDE comparisons](comparison.json), [151 call decisions](operands.tsv) and [linked Rust bytes](placed.hex). All 63,696 bytes match without normalization, up from 63,161. Together with the five unchanged JSON dispatchers this gives 112,264 raw-equal bytes across 11 FDEs.
- Runtime logs: [Static replay, corruption controls, prior failures and offline builds](validation.txt). The captured binaries were read as data only. The absolute checkout prefix is redacted.

## Which child does each tagged serializer call?

The [previous comparison](../RE-005-i3912-action-rmp-calls/README.md) left
151 four-byte PLT32 displacements open. [rmp_fields.py](rmp_fields.py)
uses the earlier Rust sections, field offsets, arm order and symbols. The
tagged payload type associated with each index is inherited from the
five call tables in the alternate compiler archive. No child body is taken
as compiler input. The analysis uses Capstone 5.0.7 with detail enabled.

First replace all eleven dispatcher bodies in memory with 00. Establish the
families from the disjoint caller and MultiSig evidence in
[dispatch_calls.py](../RE-005-i3912-action-dispatch-calls/dispatch_calls.py).
Repeat with FF and require identical predictions, including rejected
alternatives. Only then read the previous linked sections, check 329
independent predictions against prior placements and apply the 151 new
calls. Each operand is the predicted child VA minus the address following
the four-byte field. The comparison checks every byte including the fields.

### Field evidence

The source inventory covers 80 braced Rust payload structs. Read the field
order, types and camelCase keys from the Serialize declarations of the
[modules at `11a5cc8550`](../RE-005-i3912-action-enum-calls/inputs/). For the
six string writers and their six tagged struct helpers, scan direct callers
in complete FDEs. E8 byte hits are only a prefilter. Decode from each FDE
start before taking an edge. The predictions include 130 direct tag
sequences, 19 calls through a tagged struct helper and two CSigner enums.

Direct tag sequences load the two string pairs at offsets 32 through 56
and call the same writer twice. Check the map size including the tag. A
struct helper can instead receive a literal type name and length, including
for a variable field count. The four empty structs have only the two tag
writes and no following call before the return. For CSigner, the stack
length precedes the literal. Check all three strings and follow voteJail
to the family-specific variant helper.

Of 421 field witnesses, 158 use literal pointers with lengths and 263 use
inline fixstr stores. An inline key begins with the length marker and a
cursor increment. Reassemble the following stores to the indexed buffer,
including immediate, movabs and read-only vector loads. Reject missing or
conflicting bytes. For example, two overlapping stores materialize
`displayName`. Recognize a field helper one level down when the map flag
is checked near entry and its first key is within 128 bytes. The bounded
helper and collection-item scans consider FDEs up to 4,096 bytes.

Require every declared key once in order among the recognized references
to those keys. Other strings can belong to values or nested fields. For
the six cancel callbacks also check the UnvalidatedCollection wrapper
between cancels and f. All matching element writers must agree on a/o or
asset/cloid. Nine new placements share a destination with a previously
linked arm. Require the same singleton address and the earlier displacement.

### Splitting identical field layouts

Fields and writer calls alone identified 139 new sites. Each of the
remaining twelve had two matching FDEs. In the first two read-only pools
they encode RegisterReferrerAction and SetReferrerAction. In the third they
encode CWithdrawAction and CDepositAction.

Recover each pool from the established read-only tables, still withholding
dispatcher instructions. Look for the exact Rust type name, length and
field count at the first JSON serialize_struct call, within 128 bytes of
the start. Enumerate every combination of the two candidates per
MessagePack family, including all the JSON instances in that pool. Require
one consecutive run of complete FDEs, one per serializer, separated only
by 16-byte alignment. Both payloads must have the same candidate sets and
their selected runs must be disjoint. The order within a run is unrestricted.

This is an inference specific to this link. As a control, remove the field
labels from the MessagePack side for 213 independently identified groups
and search all candidate combinations. Of these, 138 gave a unique run
and all agreed. Another 60 had several runs and 15 had none. The report
retains both options for every tied site and the control indices. Neither
adjacency alone nor a future build is assumed to identify a payload.

The [tests](../../../tests/test_action_wire_rmp_fields_115.py) substitute the
other candidate, insert an intervening FDE, alter key order, corrupt length
markers and overlapping stores, swap writers, shift each destination by
eight bytes and reverse every placement to recover the earlier digests.

## Replay boundary

Registering the new comparison initially broke two prior packet replays
and four tests because they read the latest source as the earlier one.
The minimal replay changes follow one extra named prior candidate and
retain the earlier identity checks. Original compiler bytes, comparisons
and negative findings remain unchanged. This adds no new FDE coverage,
proves no full child implementation and leaves the component denominator
and identity gate open.

Run from the repository root with the authenticated capture in place.

```sh
python3 -B research/work-items/RE-005-i3912-action-rmp-fields/rmp_fields.py
python3 -B -m unittest -v tests/test_action_wire_rmp_fields_115.py
```

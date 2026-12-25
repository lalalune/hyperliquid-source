# RE-001 #3906: `L1Map` entry of an outstanding request

Component `foundation`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which value type and build shape give the `Entry::or_insert_with` body `0x24240b0..0x24243f8`, called once
from `0x2e2042e`?

Result: 840 bytes on both sides, 780 raw-equal, 64 in 16 relocation fields, **0 differing bytes outside them**
(776/776). The 48-byte exception table is equal.

## Findings

- On a miss the closure writes a log line that starts with the text `Registering request`, adds 1 to an event counter
  (value 4), and creates the record. Both the writer and the counters are behind an `Arc` of a `parking_lot` mutex.
- The record holds, by stored offset: a request number (+0x00), an empty tree (+0x08), the start time (+0x20), an empty
  time (+0x2c) and a cleared flag (+0x38). The caller searches one-byte keys in the tree; see
  [request reasons](../RE-008-node115-hotstuff-vote-and-qc/request-reasons-2e20050/README.md).
- The declaration order decides the bytes. With `started, after, done, last, replies` the body is equal. With the tree
  before the start time it has 894 bytes. With `done` and `last` in a nested struct, in either order, the length is equal
  but one store moves and 9 bytes differ. The flat order `last, done` was not tried.

## Harness

`harness/` is a probe crate, `entry/` (after [`l1_map.rs`](../../../src/node115-base/src/l1_map.rs)) and `host/`
(stand-ins for the writer and the counters). It uses one codegen unit, ThinLTO, overflow checks, `chrono` 0.4.38 and
`parking_lot` 0.12.3 from the vendored sources. `plain` and `vacant` are second users of the insertion functions that
keep them out of line; they are a build device, not a claim about the node.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log), rustc 1.95.0: two builds in new folders give the same files.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no comparison window. After:
  equal length and no difference outside relocation fields.
- Runtime logs: [offline.log](offline.log). Static comparison only; neither the node nor the probe was run.

```sh
python3 -B research/work-items/RE-001-node115-request-entry-registration/verify.py             # saved bodies
python3 -B research/work-items/RE-001-node115-request-entry-registration/verify.py --rebuild   # two new builds
```

## Limits

- Operand fields are filled from the node, not linked. Data and GOT targets are recorded, not compared.
- The writer (`0x2d4e520`) and the counter function (`0x57e7100`) are stand-ins and differ from the node's. The two
  insertion functions are not compared. `RawMutex::lock_slow` has 1,730 bytes here and 1,693 in the node.
- Field names are inferred, and an equal body does not prove the original declaration order or source text.
- The component follows the owner table (rule `inlined-location`), a lead and not a proof.
- No gate changes.

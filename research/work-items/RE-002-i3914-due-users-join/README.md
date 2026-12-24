# RE-002 #3914 · rayon join closure of the due-user collect: 0x29587b0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.
Question: is the 1,666-byte body called from the bridge helper 0x29f97e0 rayon-core's `join_context` closure for the
collect at 0x2a8ccc0, and with which types?

## Result

| FDE | Bytes | Raw equal | Outside 37 fields | Status |
| --- | ---: | ---: | ---: | --- |
| [0x29587b0,0x2958e32) | 1,666 | 1,527 | 1,518/1,518 | matched |

It is `rayon_core::join::join_context::{closure}` of rayon-core 1.12.1 for two halves of a slice of 96-byte rows, each
giving a `LinkedList<Vec<(Address, ())>>`. The source is the vendored release, unchanged. The harness is the collect of
[RE-001-i3914-due-users-collect](../RE-001-i3914-due-users-collect/README.md) with fewer second users and four codegen
units; the allocator and most manifests are shared with that packet.

[check.py](check.py) compares the complete FDE, resolves every field, requires one name per place and one place per name,
and that changing one unmasked byte fails. [test_packet.py](test_packet.py) repeats this on the committed body.
[offline.log](offline.log) has two builds with empty cargo homes and equal output.

**No callee is credited.** windows.json lists each compiled callee against the item the node reaches. Three functions
differ: the bridge helper 0x29f97e0, the deque's `resize` (644 bytes here, 547 in the node) and `wait_until_cold` (996 and
985). Every other compiled function equals the node's outside its fields, among them `StackJob::execute` 0x2a12500 for the
same types. Component: foundation, as for these registered neighbours.

crossbeam-deque is 0.8.5, as found in RE-002-node115-rayon-bridge-jobs, whose vendored copy is used. With it all six panic
locations have the node's line and column. With 0.8.8 the body is the same but two locations differ (deque.rs 64:33 and
407:29 in the node).

## Observations

* Half B is a job on this stack frame, pushed on the worker's deque. The deque is resized through 0x2d0ecc0 when full, and
  sleeping threads are woken.
* Half A runs by a direct call to 0x29f97e0. A panic in it goes to `join_recover_from_panic`.
* Then jobs are popped from the local deque (0x2d0eb60) or taken from the worker's own stealer (0x2d0eef0). Job B is run in place when it comes back, by the second
  call to 0x29f97e0; other jobs are executed.
* The result is both lists, 48 bytes.

## What the match depends on

Four codegen units without padding. With five to ten units of the same source the panic cleanup and half A are inlined
differently and the closure has 1,221 or 1,222 bytes.

## Limits

Unwind data is not compared. The body does not depend on the filter itself, only on its size and on the row and key types.

## Replay

From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs
pyelftools 0.33.

```sh
python3 -B research/work-items/RE-002-i3914-due-users-join/check.py
python3 -B research/work-items/RE-002-i3914-due-users-join/check.py --rebuild work/dj
python3 -B -m unittest research/work-items/RE-002-i3914-due-users-join/test_packet.py
```

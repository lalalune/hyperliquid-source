# RE-001 | Two more tuple line writers: (time, element)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue #3906. Static reads and compilation only. The captured node is never run.

## Result

| Address | Bytes | Raw equal | Record | Element serializer called |
| --- | ---: | ---: | --- | --- |
| `0x25ef620` | 572 | 519 | `[time, status]` | `0x2e13c40` |
| `0x50e6760` | 572 | 521 | `[time, signed actions]` | `0x5a80250` |

Both are instances of the generic `put<T>` of the
[tuple line writers](../RE-012-node115-tuple-line-writers/README.md), compiled here
from the same probe with two more record types. Each target function is equal to its
own compiled instance outside the relocation fields. [offline.log](offline.log) has the counts:
1,144 bytes, 1,040 raw-equal, the other 104 inside 28 relocation fields.

The relocation fields are not placed. [records.json](records.json) lists where each
field of the target points, read from the target, and what kind of destination that is.

## What the bytes show

- The record is a pair `(NaiveDateTime, E)` with the element stored inline at offset 0x10.
  The time goes through the shared `collect_str`, the element through one out-of-line
  `serialize` call with the element's address. The registered `0x50e39e0` differs only
  in loading the element through a pointer (`(NaiveDateTime, &Block)`).
- `0x25ef620` is called once, from consensus code. Its element serializer `0x2e13c40` is
  labelled `ConsensusStatus` in the registry. `0x50e6760` calls `0x5a80250`, labelled
  `NvStreamSignedActions`. The probe's `Status` and `Signed` are stand-ins: only the
  element's offset and the out-of-line call reach the line writer.
- The component is `foundation`, as for the other tuple line writers: the body is the
  liner's generic `put`.

## Not solved: nested tuples

The other 24 line writers on this part list (for example `0x25ec850`, `0x25ed7f0`,
`0x25f0250`, `0x25ef140`) write `[time, [name, ...]]`: an inner tuple whose first
element is a string loaded from the record at +0x10/+0x18. Compiling
`(NaiveDateTime, (&str, &E))` gives 965 bytes against 947. The only difference is that our
code reloads the serializer's writer pointer from the stack before the string and before
the following comma. `Box<str>`, `String`, a derived tuple struct, hand-written
`serialize_tuple`/`serialize_seq` impls (with and without `#[inline]`), a second caller of
the inner tuple serializer and node crate codegen-units 1, 4 and 64 did not remove the reloads.
Without `#[inline]` the hand-written impls are not inlined at all (572 bytes).
Nothing of these is registered here.

## Reproduce

The build needs rustc 1.95.0 and the crates in `probe/Cargo.lock`, as for the earlier packet.

```sh
p=research/work-items/RE-001-node115-foundation-status-line-writers
python3 -B $p/rebuild.py --check
python3 -B $p/rebuild.py --recorded
python3 -B -m unittest tests.test_foundation_p03_packets_115
```

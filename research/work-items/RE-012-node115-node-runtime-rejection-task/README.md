# RE-012: What does the rejection greeting task of node #115 own, and how does it log?

- Component: `node-runtime`, with bodies of `foundation` and `transport`, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation, with the inferences listed under Limits
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

A connection over the limit gets a greeting from a spawned task
(`connections.rs:571`). The task owns a stream, an inline 0xa0-byte greeting,
the peer's IP and an `Arc<Mutex<Writer>>`. If the write fails, it appends
`("could not send rejection greeting", ip, error text)` to that log.

[probe/](probe) reproduces seven bodies in full outside their relocation fields.
With their copies that is 33 places and 11,057 bytes. They are
relocation-qualified, not raw-equal.

This packet registers 21 of them, 7,497 bytes. Four greeting drops (`0x5a50710`,
`0x5638bd0`, `0x2c9d340`, `0x2ab9810`) belong to
[wave 7](../RE-012-i3927-node-runtime-first-party-logic-wave7/), which published them
first and also places their operands. The eight `L1Map` pair drops were
registered at the same time from an independent harness, by
[RE-001-node115-foundation-l1pair-drop-variants](../RE-001-node115-foundation-l1pair-drop-variants/).
The bodies here agree with both packets and are not counted again.

| Body | Address | Bytes | Windows | Credit |
| --- | --- | ---: | ---: | --- |
| `Writer::append`, one per record type | `0x4e3d890` | 634 | 4 | first-party |
| Drop of `Writer`, with its last flush | `0x5a4d200` | 360 | 11 | first-party |
| Drop of the rejection task | `0x5a3d8e0` | 365 | 1 | drop glue |
| `Arc<Mutex<Writer>>::drop_slow` | `0x5a8c110` | 100 | 1 | library |
| Drop of a typed frame write | `0x5a40000` | 102 | 2 | drop glue |
| Drop of the greeting | `0x5a50710` | 166 | 6 | drop glue, two windows here |
| Drop of a pair of `L1Map`s | `0x5a5c000` | 362 | 8 | registered elsewhere |

First-party windows are 6,496 bytes. The other 1,001 registered bytes follow from
type layouts alone and are registered as Rust library dependencies.

## The log

```rust
pub fn append<T: Serialize>(&mut self, record: T) -> DateTime<Utc> {
    let now = Utc::now();
    self.write(now.naive_utc(), &(now.naive_utc(), record));
    now
}
```

Every line is therefore `[time, record]`, and the caller gets the time back.
`write` is the function of the
[latency record packet](../RE-012-node115-abci-latency-record/README.md), inlined here.

## The greeting

The release code fixes what each form of the greeting owns:

- The state form owns a byte vector at 0 and a hash at 0x18. The other forms own nothing.
- The hash owns two vectors of 72-byte elements, or two `L1Map`s at 0 and 0x20
  with 96-byte entries, or one 0x1830-byte box.

This agrees with `GreetingHash` in `src/net-utils/src/stream_protocols.rs`:
72 bytes fit a signature, 96 an address with a signature, and 0x1830 is three
2,064-byte records. It differs in two ways. That source keeps the second form in
`Vec`s, and boxes the hash. In the target both are inline `L1Map`s in an inline hash.

## Copies

Each copy has its operands resolved on its own. Only these may differ, and each
must pass its own test in [rebuild.py](rebuild.py): the line writer of the record
type, and drop glue that every crate compiles for itself. Three greeting copies
call a 264-byte form of the pair drop (`0x26b7430`, `0x2ac9060`, `0x2cabdf0`).
That form is not reproduced; the check covers its extent and its second `L1Map`.

## Not matched

| Function | Address | Target bytes | Closest |
| --- | --- | ---: | --- |
| Poll of the task | `0x5a645e0` | 1,202 | 1,182 |
| Spawn | `0x5a64350` | 653 | 651 |

Both depend on how the crate is split into codegen units. With three units the
poll differs from the target only in register choice and in the write
description (`rcx`, `r8`), which the compiler drops because the encoder is in the
same unit. With four or more the description is passed, but the greeting's drop is
inlined. Its inline cost is then 240 against a limit of 250. The spawn came to
651 bytes only in a variant with 24 more typed writes, which is not kept here. It also
has a linker-relaxed thread-local load, so it needs placement to compare.

## Checks

[build.sh](build.sh) compiles the probe with three units and with seven, because
the task's drop only appears in the first and the writer's drop only in the second.
All 71 operands of the seven bodies are resolved. Each of 1,805 code bytes changed
alone is rejected. Tests redirect every operand of every body and of one copy of each
repeated body.

## Limits

- Type, field and function names are ours. `Vec<u8>` and the element types only fix sizes.
- The greeting's encoder and the line writers called here are stand-ins.
- `others.rs` holds invented callers. They keep shared code out of line and claim nothing.
- Unwind tables are not compared. No gate is requested.

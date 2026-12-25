# RE-011 · #3917 · Settling expired bridge events

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new FDE, `0x2922b10..0x2923c2e`, 4,382 bytes. Addresses are ELF VAs. Static comparison only. No
captured executable ran. No gate change.

This was the only function on the [list decided from the binary](../RE-011-i3917-bridge-binary-inventory/README.md)
without a window. `0x2bdf8f0` calls it at `0x2bea045`.

## Observations

It is the third instance of the [statistics step](../RE-011-i3917-bridge-statistics-prune/README.md)
(`0x5afedf0`, `0x5aff7c0`), with the validator map at `+0x968` of the context. The other two call `0x53758a0`
to end the vote on an event. Here that function is part of the step:

- remove the votes of the event from the tracker at `+0x18`; without votes there is no result;
- if the votes agree on one claim, copy the addresses that voted for it into a set;
- copy them a second time and, if the threshold is at least the share that voted, collect the active validators
  that did not vote. This list is freed at once. The two other instances do the same;
- return the first set.

The rest is equal to the twins: the pending count of each voter goes down by 2, and each active validator gets
one more event and either one more vote or the time of its first miss.

## Reconstruction

[probe.rs](probe.rs) is the twin source with the vote's end written out. What decided the match, all inferred
from code generation:

- The event is passed by value to the inner function.
- The function that takes an expired event from the queue has no inline attribute. With `#[inline(never)]` the
  loop is rotated earlier, and one constant is loaded at another place.
- Nothing calls the step directly; [probe.rs](probe.rs) only gives out its address. In the node the caller is in another
  crate. With a direct call, the compiler passes the active set itself instead of a reference to it.
- The lookup in the two-form map has no inline attribute and is compiled in another codegen unit than the step.
  The library's tree search then stays a call.
- The address hash and the `indexmap` methods share a unit, as for the twins.

[users.rs](users.rs) and the `mixers!` lines are not in the node. They keep the library functions out of line and set the
sizes that lead the compiler to this arrangement. They were found by search and get no credit. No special
compiler flag and no edited library is needed.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-011-i3917-bridge-settle-expired
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/settle-expired
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It checks the type, addend, symbol and
destination of all 44 fields, the import and panic slots, three panic locations, three constants and the
calling instruction. The whole unwind record is equal to the target: common record, personality, frame
instructions and exception table ([unwind.tsv](unwind.tsv)). It rejects every single-byte flip, each omitted or redirected field and a
truncated body. [Eight tests](tests.rs) cover the layout, votes and misses in both map forms, the delay, a delay
past the calendar, votes without agreement, counters at their maximum, validators that left and the list
of missing validators. [Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. A
  [second packet](../RE-011-i3917-bridge-settle-expired-relocations-final/README.md) fills them.
- `retain`, `remove`, `entry` and `or_default` are stand-ins that call functions the tests supply. So are the two
  time functions behind the queue step. The node's versions have windows of their own in other packets.
- The time used when the delay leaves the calendar is outside this function, so the comparison does not cover it.
- The arrangement of codegen units describes this small build. The node's own is not known.
- All names are ours.

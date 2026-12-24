# RE-011 · #3917 · Signing statistics of the bridge validators

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Two new FDEs of 2,509 bytes. Addresses are ELF VAs. Static comparison only. No
captured executable ran. No gate change.

| Step | Caller | Validator map in the context |
|---|---|---|
| `0x5afedf0..0x5aff7bd` | `0x54b3e09` in `0x54a9c70` | `+0x14d8` |
| `0x5aff7c0..0x5b0018d` | `0x54c03d3` in `0x54b66b0` | `+0x968` |

## Observations

The step first removes the statistics of every address that is not in the active
set. Then it takes expired events from the queue at `+0x60` until none is left.
For each one it:

- ends the vote on the event (`0x53758a0`, called from `bridge2.rs:477:60`) and
  stores the time of the event at `+0x1d8`;
- goes on to the next event if there was no agreement;
- takes 2 off a counter of each voter in the validator map, down to zero at most;
- adds 1 to the event count of each active validator. For a voter it also adds
  1 to the vote count and clears the time. For the others it sets the time,
  unless one is already set.

The two functions differ in the offset of the validator map and in the `retain`
function they call. An [earlier packet](../RE-001-i3917-bridge-stats-twins-partial/)
established this and had 354 of 518 instructions. Its record stands as the state
at that time.

## Reconstruction

One generic function in [probe.rs](probe.rs) gives both. These are inferences
from code generation:

- The validator map is `indexmap` 2.10.0 with `hashbrown` 0.15.4, taken from the
  copies already in this repository. The address is hashed as 20 plain bytes.
- The addresses are copied by the loop patterns, not with `copied()`, and the
  active set is dereferenced before `retain`.
- What decided the match is which library functions share a codegen unit. The
  B-tree node functions must be compiled with the step itself. The tree
  iterators, the address hash and the `indexmap` methods must be together in a
  second unit, and the `hashbrown` lookup in a third. Of twelve
  arrangements that keep the node functions with the step, only this one gave the
  right size. No special compiler flag is needed.

[users.rs](users.rs) holds functions that are not in the node. They call the same
library functions, or only have a size, and lead the compiler to that
arrangement. They get no credit.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-011-i3917-bridge-statistics-prune
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/statistics-prune
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It
checks the type, addend, symbol and destination of all 23 fields, the import and
panic slots, the four panic locations and the calling instruction in the target.
It rejects every single-byte flip, each omitted or redirected field and a
truncated body. [Five tests](tests.rs) cover the layout, votes and misses, an
event without agreement, counters at their maximum, and validators that left, in
both forms of the statistics map. [Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. The
  windows are relocation qualified.
- Taking an event and ending its vote are stand-ins here that call functions the
  tests supply. `retain`, `entry` and `or_default` behave as needed but are not
  the node's versions. All of them have windows of their own in other packets.
- The location passed when a vote ends names our source file, not `bridge2.rs`.
- The arrangement of codegen units describes this small build. The node's own
  is not known.
- All names are ours. Unwind records and exception tables were not compared.

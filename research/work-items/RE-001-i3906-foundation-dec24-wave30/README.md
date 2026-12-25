# RE-001 / #3906: foundation, wave 30: drop of a request future with a time limit

`0x5a4a630` of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), 186 bytes. So far it was listed as an
extent mismatch: 188 bytes against 186, from a hand-written imitation of the control flow
(`RE-001-i3929-shared-return-distance`). Here the function comes from a real `async fn` and has the size of the whole FDE. It equals the
FDE in all bytes outside its operands (164 raw-equal bytes).

## What it is

The compiler-generated drop of a suspended future: an `async fn` that waits for another future inside a timer (`0x5a45c10` drops both).
The same function is used a second time four levels further in, around the innermost future (`0x5a41000`), with the timer of `0x5a44990`.

| Offset | Content |
| --- | --- |
| `+0x1c82` | state of the outer function: 0 not started, 3 waiting |
| `+0x1c81` | its drop flag, cleared after the drop of the timer at `+0xe28` |
| `+0xe10`, `+0xe00`, `+0xdf8`, `+0xdf0` | states of the four functions in between |
| `+0xb8` | the innermost future before the last of them runs |
| `+0xdea`, `+0xde9` | state and drop flag of the inner use, with the future at `+0x518` or in the timer at `+0x950` |

## What the source form decides

- The function moves the future into the timer **only on one path** (here: it returns early when there is no limit). Without such a path
  the compiler makes no drop flag, and the node clears one at both levels.
- Both the flag and the state follow a further byte: a `bool` argument that is used after the wait.
- The offsets fix the sizes of the captured values: 0x428 for the innermost future, 0x70 for the timer, an 8-byte limit and 0x30 bytes
  of other plain arguments.

All 16 unit counts from 1 to 16 give the same body. The source is sufficient, not proven to be the original text. The meaning of the
captured values is not known, and other divisions of the same bytes among the four functions give the same offsets.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; the lock file has no registry entry and the
  harness has no dependency outside this directory. Nothing is linked into an executable or run.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.
- 4 of 6 operands are not proven: the callees are stand-ins (`timer.rs`, `inner.rs`), namely both timers and, twice, the innermost future.

## Registry

This packet registers nothing. The range is held by the extent-mismatch row `node115-shared-return-distance-5a4a630` in
`research/byte-windows/foundation-shared-return-distance.json`, a shard of another worker. `proposed-window.json` is the row that can
replace it. No component gate changes. `offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.

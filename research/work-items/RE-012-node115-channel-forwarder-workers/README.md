# RE-012: What do the delayed channel workers of node #115 compile from?

- Component: `node-runtime` (workers) and `transport` (`net_utils` channel), issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation; relocation-qualified, not raw-equal
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

A worker receives `(due, item)`, sleeps until `due`, and sends the item on. It ends
when either side is closed. [probe/](probe) compiles to seven complete functions
that equal the target outside their relocation fields:

| Function | Address | Bytes |
| --- | --- | ---: |
| Worker, one-pointer item (`node/src/channel.rs:16`) | `0x2e075f0` | 1,030 |
| Worker, two-pointer item | `0x2e071c0` | 1,064 |
| Worker future drops | `0x2de04b0`, `0x2ddfd00` | 295 + 282 |
| Channel sender drop, one-pointer item | `0x2dd8a20` | 270 |
| Channel `send`, one- and two-pointer item | `0x2cee110`, `0x2ced920` | 302 + 276 |

That is 3,519 bytes in seven new windows, 2,671 of them in `node-runtime`.

## What the source must say

Each row undoes one choice in the final probe. Lines are matching instructions.

| Change | Worker 1 (1,030 B, 252 lines) | Worker 2 (1,064 B, 251 lines) |
| --- | --- | --- |
| none | 1,030 B, 252 | 1,064 B, 251 |
| `break` instead of `return` after a failed send | 991 B, 201 | 1,028 B, 198 |
| `recv().await?` instead of testing `is_some()` | 1,012 B, 232 | 1,044 B, 228 |
| finite test as a plain `if`, not through a `Result` | 1,030 B, 244 | 1,064 B, 243 |
| `#[inline(never)]` on `send` | 1,031 B, 251 | 1,065 B, 250 |
| `node` at edition 2021 | 1,021 B, 242 | 1,055 B, 241 |

- The wait is 0 if `due` has passed, else the seconds between the two times, at
  least 0, and 0 if that is infinite.
- `send` counts the item, sends it, and on a closed channel drops the item, undoes
  the count and returns error 0. Success is 5, so the error enum has five variants;
  the names of the other four are not known.
- `send` is `#[track_caller]`: the workers pass `channel.rs:20:33`, which it ignores.
- The two-pointer item is an enum: either two `Arc`s or one, and the single `Arc`
  is the type that the first worker forwards.

Edition 2024 for `node` was first seen in
[node-disabler-poll-match](../RE-012-node115-node-disabler-poll-match/).

## Two builds

The probe is compiled twice. The cargo feature `workers` adds unrelated functions, which
changes how rustc groups functions into codegen units. With it the workers match;
without it the two `send` functions match. No single grouping that gives all seven was
found in a short search. The source of the matched functions is the same in both.

## Operands

All 132 fields are resolved in the target, and 26 jump table entries lead to the
compiler's code offsets. The constants are 1e9 and infinity. The tokio Location is
`unbounded.rs:167:47` in both, as in tokio 1.53.1. The two item drops beside `send`
and beside the workers are separate copies in the target as well.

The sender drop has the same code as seven other functions. `0x2dd8a20` is the
one the first worker calls, and only that one is registered.

## Limits

Item types, names and the filler functions are stand-ins. The receive polls `0x2cddeb0` and
`0x2ce0f40` have the right size and differ only in two thread-local operands that
the linker rewrites; they are not claimed. The third worker, `0x5a71040`, is still
open. Unwind tables are not compared. No gate changes.

## Reproduce

Every dependency is a copy vendored in this repository, so an empty Cargo home works.

```sh
./build.sh OUT && python3 rebuild.py --objects OUT --check
```

Each of the 2,991 compared code bytes is changed in turn and rejected. The test also
moves every operand.

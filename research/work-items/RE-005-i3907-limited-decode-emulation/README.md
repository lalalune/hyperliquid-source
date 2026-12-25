# RE-005 #3907: the twelve bounded decodes of net_utils::tcp::typed run whole, in every tokio context

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no new byte windows.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses with
  half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `b2feeec38f`.
- Claim status: the rows are observations, produced by interpreting target instructions with `tools/x86_115.py`.
  Names are descriptive unless quoted from the target.
- Scope: the issue's behaviour criteria for the five entries that had never run (`0x26fe940`, `0x26ff210`,
  `0x26ff830`, `0x27005e0`, `0x4e48760`) and the seven others of the same form.

Correction: earlier texts of this lane say that these five read a frame from a socket. They do not. They get the bytes
of a complete frame: `fn(out, bytes, length, limit, blocking)`.

| Value | Entry | In-place copy | Decoder |
| --- | --- | --- | --- |
| peer greeting | `0x2700010` | inside | `0x2ce1590` |
| state greeting | `0x26fe940`, `0x5860cd0` | inside, `0x4e483d0` | `0x2ceaf00`, `0x5821aa0` |
| gossip response | `0x26ff210`, `0x58606f0` | inside, `0x4e465a0` | `0x2e466b0`, `0x5aac7c0` |
| key-value page | `0x26ff830`, `0x5860a90` | inside, `0x4e47570` | inlined, `0x5821940` |
| consensus message | `0x27005e0` | inside | `0x2b6aea0` |
| gossip request | `0x5860970` | `0x4e4a1e0` | `0x5aac6a0` |
| streamed block | `0x5860bb0` | `0x4e49490` | `0x4eff5f0` |
| optional reply | `0x5860e10` | `0x4e48760` | `0x4e05020` |
| keyed number | `0x5860830` | `0x4e49110` | `0x5821720` |

## What an entry does

It reads the clock, decodes under the limit with a new byte counter, reads the clock again and drops the difference. In
blocking mode the decoder runs inside tokio's `block_in_place`, and afterwards the once-cell of the cached program
arguments (`0x64f01d8`) is filled if it is empty.

| Context | Setup | Result |
| --- | --- | --- |
| direct | not blocking | decodes; no thread-local storage is touched |
| outside | no runtime entered | decodes |
| first | the thread never used tokio | registers the destructor of tokio's context, then decodes |
| entered | inside `block_on` of a multi-thread runtime | leaves the runtime, decodes, enters it again |
| worker | on a worker thread | the same, and the task budget comes back |
| current | inside a current-thread runtime | panics at base/src/u.rs:531:9 before it decodes |
| gone | tokio's context is already destroyed | panics with the access error |

## Rows

`vectors.tsv` has 13,125 inputs: every sample of every type in every context, whole, with a suffix and one byte short.
In three contexts also each byte changed to `fe`, cuts, limits and refused allocations.

Every row is compared with the bare decoder on the same input: state, error, allocator calls, allocations left, and the
bytes that the target's encoder gives for the value. So the entries add only the context handling:

- A suffix after the value is accepted.
- The error of the decoder comes back unchanged, and nothing stays allocated.
- The `context` column is `budget.budget.runtime.state` before, during and after the decoder. The third number is 1
  with a runtime entered and 2 while the decoder runs.

## Rust comparison

`src/net-utils/src/tcp/typed/limited_decode_115.rs` calls the private `decode` of `typed.rs` in seven real contexts
(runtimes, worker tasks, new threads, a thread that is ending). All 12,750 compared rows agree. The other 375
rows have a refused allocation, after which the target does not return. In the context "current" the panic text is
compared, in "gone" only that the call panics. No Rust source had to change. A second test decodes a probe value and checks that blocking is allowed exactly
while it is decoded.

## Controls

- Each of the 204 conditional branches that ran in the 19 functions of `SCOPE` was inverted. All change a row.
- `rust_mutants.py`: 7 wrong versions of `typed.rs` and `write.rs` fail the tests.

## Reproduce

```sh
P=research/work-items/RE-005-i3907-limited-decode-emulation
python3 -B $P/verify.py
python3 -B $P/rust_mutants.py
(cd src/net-utils && cargo test --offline --locked --features async-tcp --lib limited_decode_115)
```

`offline.log` holds the outputs and tool versions.

## Unknowns and limits

- Models: allocator, memcpy, the clock, the registration of the destructor, `Once::call` and the panic entries. The
  interpreter does not know the `fs` prefix; the packet adds it.
- Handing the core of a worker to another thread is not modelled. The worker rows start after another
  `block_in_place` already gave the core away.
- 3,272 of the 4,018 instructions ran. `verification.json` lists the others: unwinding, no-ops, a length check that
  cannot fail, and a second check for a context that is unused or gone in the middle of a call.
- That the program arguments are read cannot be seen from the Rust function, so no test covers that line.

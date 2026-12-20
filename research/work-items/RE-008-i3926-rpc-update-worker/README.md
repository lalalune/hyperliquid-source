# RE-008 · Stateful RPC store updates, from receive to release

[Consensus #3926](https://github.com/lalalune/hyperliquid-source/issues/3926)
needs working Rust behavior and whole-function comparisons. The
[constructor](../RE-008-i3926-rpc-store-constructor/README.md) linked
the poll pointer in its worker descriptor but stopped at an opaque
`apply` call. Its 791-byte poll model left the update decisions open.
This packet follows those decisions across repeated suspensions in
the 1,537-byte target and adds a
[Rust update worker](../../../src/node115-consensus/src/rpc_updates.rs).
One complete **501-byte Tokio receive helper** qualifies after placement.
The outer worker has behavioral evidence only.

Target Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and comparison baseline `89b86aaba777253dfc2c6544a7c0601822213fad`.
Addresses are ELF virtual addresses, ends exclusive. Static interpretation
and independent Rust tests only. New code is MIT. No gate changes.

## Order matters

At `0x4faf9c0..0x4faffc1` the outer state byte is at +128. Two nested
receives have state bytes at +120 and +112. The [earlier dispatch
study](../RE-001-node115-rpc-store-update-dispatch/README.md) established
the tag and report branches. [interpret.py](interpret.py) now steps the
worker instructions, including the jump tables and the atomic operations.
It preserves the same 136-byte future between calls.

| Input at `0x4fafab4` | Observed effect |
| --- | --- |
| 3 | All three state bytes become 3. The worker returns pending without reading the clock. |
| 2 | Release the receiver and both store handles, then the owner. All three states are 1 and the poll completes. |
| 1 | After the time check, pass the key and shared transaction handle to `0x4f25d60`. |
| 0 | After the time check, pass the key and boxed block to `0x4f0f310`. |

For either item, `f0 48 ff 48 10` at `0x4fafb11` decrements the meter.
The gate call via `0x64e0008` uses the 60.0 input set in the constructor.
A nonzero result reads the transaction count at `0x4fafbd7` and the
block count at `0x4fafbf4`. These are separate reads. The writer call
at `0x4fafc80` precedes the store change, even if the incoming key
will replace an existing one. The payload contains the title and a pair
of labelled counts as in the [counter evidence](../RE-008-node115-rpc-store-counters/README.md).
The setter receives all 32 bytes. The normal continuations rearm the
receiver at `0x4fafd9e` and may consume another item before returning.

The [poll traces](polls.tsv) use nanoseconds from the Unix epoch.
For example, `edges` starts with a suspension, then consumes a
transaction at zero, a block at 60 seconds and a replacement transaction
one nanosecond later. The reports are (0, 0) and (1, 1). A subsequent
clock rollback does not reset the timer. The replay interprets the
[UTC gate](../RE-012-node115-utc-cadence-order/README.md) at `0x154ce40`,
duration conversion `0x15ed960`, rollover `0x162a9a0` and day addition
`0x16290d0` with the supplied sample. The Rust replay uses the strict
`node115_base::cadence::FlushGate` with a 60-second period. The network
pool's separate backwards-clock behavior is unchanged.

## Inputs, controls and ownership

The reference harness supplies queue results, clock samples, store reads
and insertion handoffs, contention outcomes, initialization and output
boundaries. A small dictionary per store supplies the counts in these
short runs. It does not establish the eviction policy. The tests use
synthetic keys sharing their first 24 bytes and distinct payloads on
replacement. The large-limit check separately uses the reconstructed
[FIFO](../RE-010-node115-rpc-store-fifo/README.md).

* [vectors.py](vectors.py) checks 174 schedules and 407 calls, including
  every partition of one to four items of either type into successive
  batches. It checks all 32 last-owner combinations, a closed future's
  resume panic, and all four receive tags against all 256 return bytes at
  the machine branch. Noncanonical bytes are never passed as Rust bools.
  Five one-byte changes alter the saved state, termination, meter,
  reporting decision or store routing and are rejected.
* [unwind.py](unwind.py) uses the actual 20 exception ranges to enter
  the specified landing pads at a supplied throwing call. It supplies an
  exception pointer and selector, and checks the propagation and cleanup
  calls. [34 cases](cleanup.tsv) include eight secondary failures.
  A failed report unlocks its guard and releases the pending update once.
  After a store accepts the handoff, the caller does not release the
  update again. Receiver and pair cleanup instructions are interpreted,
  with final release helpers observed at entry. This models the caller
  at a boundary. It does not imply that each callee can actually unwind.
* The normal schedules and ownership checks reach 243 of 325 worker
  instructions. With supplied unwinds and synthetic saved-state
  controls this rises to 321. Three jumps and a trap following
  non-returning panic calls are not reached. No malformed Rust future is
  constructed.
* [check.rs](check.rs) links the real metered channel, worker, consensus
  lock wrappers, time gate and FIFO stores. It compares each observable
  event and both stores after each poll. The interpreter checks the
  initialization and contended lock internals separately. The Rust
  checks also run cancellation, a failed report and eviction after
  100,000 distinct keys. Updating the oldest key leaves it first in
  line for eviction. The other cache can still contain that key.
  The [crate tests](../../../src/node115-consensus/tests/rpc_updates.rs)
  supply unwinds at five callbacks for each payload type.

## The helper called by the tested worker

The worker's direct call at `0x4fafab4` targets `0x5aabb20..0x5aabd15`.
[poll.py](poll.py) selects the compiler function by following the
object relocation from the metered receiver to `PollFn::poll`, then
checks that same call edge in the actual Rust test executable. The
[preserved object body](poll.bin) and [record](records.json) cover
the whole STT_FUNC and target FDE. Neither has been shortened or padded.

| Measure | Bytes |
| --- | ---: |
| Raw equal | 445/501 |
| Outside the compiler and relaxation fields | 435/435 |
| After binding 13 displacements and two TLS references | 501/501 |

The two queue removal calls share one symbol. The context destructor
references instead name two distinct functions in both images.
The yield Location ends in `src/task/coop/mod.rs` at 397:13. The CIE,
personality, frame range, call-frame program and exception table agree.
PC32, PLT32 and GOTPCREL use `destination − field address − 4`. The
two IE-to-LE rewrites preserve the destination registers and load the
signed thread-pointer offset. The executable value follows from the TLS
symbol and aligned PT_TLS size. The target offset −4,400 is checked
independently in both [sibling polls](../RE-012-node115-channel-forwarder-inlined/records.json).
The [controls](../../../tests/test_rpc_update_worker_115.py) reject
changing any byte, exchanging the two destructor targets, changing a
TLS register or corrupting a field's identity.

This window counts only as a vendored dependency. The [runtime
inventory](../RE-012-node115-node-runtime-mapped-inventory/inventory.tsv)
listed it as a 501-byte lead between known functions. The metered
receiver's compiler symbol and the complete body now identify the
Tokio code, so the generated runtime denominator loses that lead.
The source inventory is unchanged. The nested list
removal at `0x5819590` measures 426 bytes in the test link and 471 in
the target. It is not credited here. The production scheduling context,
concurrent interleavings, allocations inside supplied operations, file
I/O and machine identity of the outer worker all remain open. The next
comparison is the outer poll using the same suspension boundaries and
a profiled-lock specialization.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7
and pyelftools 0.33. The inputs are local and locked. Rust tests use
the real library implementations with synthetic values. The comparison
uses sixteen codegen units for dependencies, four for the test binary
and ThinLTO. The repeat uses three units, then four without stack-slot
reuse. All three emit the same 501 bytes. The diagnostic setting is
unnecessary for the default replay.

```sh
p=research/work-items/RE-008-i3926-rpc-update-worker
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B -u "$p/replay.py" --debug-too --repeat
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml --test rpc_updates
CARGO_NET_OFFLINE=true python3 -B tools/run_tests.py tests --only test_rpc_update_worker_115.py
```

The first generation ran `vectors.py --write`, `unwind.py --write`
and `replay.py --write` in that order. The commands above compare
without rewriting. See [offline.log](offline.log).

# RE-008 #3926 · Request book and the one-second boundary

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference a41df3ad54. What deadline and physical storage transitions can
produce the [logical decision](../RE-008-node115-hotstuff-vote-and-qc/request-reasons-2e20050/)
when a second reason arrives for the same key?

## Evidence

The [logical model](../../../src/node115-consensus/src/voting/request/state.rs)
takes a deadline callback. Here the caller uses the repository's cadence
conversion and Chrono 0.4.38. The constant loaded at 0x2e20527 from 0x4592b0
is 1.0. The following slots resolve to the duration conversion, time addition
and date adjustment. Both fallback paths select the same three words at
0x4679d0, consistent with the maximum timestamp.

The reason insertion at 0x2e204ef precedes the previous-time test at
0x2e204f9. The comparison at 0x2e20689 uses signed, unsigned, unsigned
lanes. Equality with the deadline permits a request only when pending
is clear. With no previous timestamp the pending guard still applies.
Accepted requests update the word, time and flag before acquiring the
writer lock. The action uses the query hash and the word from store +0x2c8.

The map at store +0x228 uses 96-byte rows. Below 32 entries a tree
converts to ring storage. A ring miss with at least 64 rows promotes to
a tree. Hits at that boundary stay in the ring. The two transitions
are tested separately from the one-second rule.

## Whole function and helper

The node FDE [0x2e20050, 0x2e20afe) is 2,734 bytes. The unlinked Rust
request symbol is 2,986 bytes. There is no aligned comparison or match.
Rust inlines several key comparisons and calls a separate reason insert.
The node calls the ring search at 0x2e201b2 and searches byte keys inline.
The compiler field offsets in records.json refer to the Rust symbol only.

The rebuild follows the registration relocation in this same object.
Its destination reproduces the [previous registration body](../RE-001-node115-request-entry-registration/)
byte for byte before linking. All 840 bytes agree after applying the 16
previously observed destinations. The unwind comparison is equal. This is
target-assisted and adds no second window for the helper.

## Reproduction and limits

From the repository root on Linux x86-64 with Rust 1.95.0 and Capstone:

```sh
python3 -B research/work-items/RE-008-i3926-request-book/verify.py --rebuild
PYTHONPATH=tools:tests:. python3 -B -m unittest -v test_consensus_request_book_115
```

The checker reads the node as data and rejects 16 changed operands and
branches. The build copies the earlier MIT registration harness to a
temporary folder, uses the full hybrid map with its insertion helper kept
out of line, and retains additional collection callers to control inlining.
Only synthetic Rust tests execute.

* 88 cases compare outcomes, retained reasons, stored times, words and
  flags with the logical model across leap day, year rollover, maximum
  time, duplicate reasons and pending states. Times in the logical oracle
  use ordered day numbers. These fixtures do not establish a public ABI.
* 20 cases vary initial size, backing collection and presence of the key.
* 16 in-memory writer cases vary stream presence, replacement and flush
  flags. The event carries the range and the accumulated reason count,
  including the reason from a suppressed middle attempt. See the
  [report layout](../RE-008-i3926-request-range-reports/) and
  [writer model](../RE-012-i3911-writer-drain/).

The clock, rotation decision, registration sink, counter and flush result
are stand-ins. Completion state is supplied by the fixture. No file output,
peer traffic, asynchronous response behavior or gate change is claimed.

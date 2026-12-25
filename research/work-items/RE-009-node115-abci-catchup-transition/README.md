# RE-009 #3923 · Applying a block during non-validator catch-up

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 7f21f18d2f99514a8d8d5c84635931ecb883bada with the
concurrent ABCI engine and application changes for #3923. Addresses are
virtual, ends exclusive. The captured ELF is read solely as data.

## Observations

The [catch-up constructor](../RE-009-node115-abci-catchup-constructor/README.md)
receives mode 2 from the poll at 0x2b1df60. Calls at 0x2d2766f and
0x2d24ed9 enter the **same** selector, 0x2d25620. The application wrapper
at 0x2774590 forwards the owned input and engine at 0x27745e0. Its TLS
guard is outside these measurements.

The following counts come from exact .eh_frame ranges and linear x86 decode.
The last column counts distinct instructions reached across the unmodified
fixtures. It includes each instruction once regardless of loop count.

| Function | FDE range | Bytes | Reached / decoded |
|---|---|---:|---:|
| Constructor | 0x2d275d0..0x2d27712 | 322 | 44 / 68 |
| Apply | 0x2d23610..0x2d2561c | 8,204 | 548 / 1,580 |
| Selector | 0x2d25620..0x2d275c3 | 8,099 | 1,335 / 1,688 |

At admission, 0x2d236b1..0x2d23744 checks the optional freeze height,
strictly increasing round, stored parent round, both parent-time words,
equal input lengths, then chain tag 3. The panic locations resolve to
exchange.rs line 607 and engine.rs lines 168–175. Entering the begin
routine at 0x2bdf270 with the replay bit set updates the stored time
pair only for a later incoming clock. It saturates height, clears the
action tag, writes round (also to +0xe08 and +0xf28), and divides the
incoming millisecond count by +0x4198. Both a 32-bit and a 64-bit DIV
can trap after these stores. If the quotient advances the marker, the
worker captures the incoming and previous clocks. The tag/index pair
then becomes (1, 0). Queue +0x40c0 uses the stored clock. Its 328-byte
elements feed 360-byte receipts via 0x231bf90.

The 40-byte header rows have a 32-byte prefix and an Arc pointer. At
0x2d23a58..0x2d23a61 the caller borrows the payload at pointer +16. It
keeps a separate (index, prefix) vector. The synthetic high-bit payload
descriptor exercises the early exit at 0x2d239c3. This is a control on
bytes and does not establish a valid encoded input for this niche.
0x26a1e90 compares the worker result count and enters 0x231b370. The
64-byte joined rows enter a map by numeric index. A miss at 64 entries
promotes the ring through 0x23b8e90. 0x236eaa0 returns 56-byte groups in
index order even with repeated prefixes.

After 0x22ed900 the mode-2 arm increments the shared counter at
`[[engine+0x458]+0x10]` with wrapping LOCK INC, then compares the result
with height. A saturated height of u64::MAX and a counter that wraps
to zero diverge here. The comparison precedes the selector. Success
preserves both receipt vectors and the end worker's 72 bytes, puts the
absent-checkpoint marker at +0x78, and reports a change of the optional
freeze at +0xf8. The inactive payload bytes have no asserted value.

At 0x2d25620 the first freeze check is skipped at multiples of 10,000.
Mode 2 returns before the second check. This lets the constructor accept
a past freeze at 10,000, while the next application rejects it before
begin. An end hook introducing a past freeze at that same height returns
success. Other modes still enforce a second freeze check. Equal height
takes precedence over the periodic save token. Ordinary heights use
+0x39c8 for the raw cadence.

The ordinary selector inserts raw values at +0x400 and linked values at
+0x3e0. Each history independently demotes a tree below 32, promotes a
ring on a miss at 64, and retains the greatest 50 on reaching 51. These
tests traverse the target ring and tree operations, including the calls
to 0x2dd1b80 and 0x2dd0b50 and numeric-key selection before them. New
values below the cutoff can disappear immediately. A save transfers
its 56-byte descriptor, height, linked value, and raw value in that order.
The independent UTC samples are the cleanup hour, directory date when
the hour reaches two, visor timestamp, and maintenance timestamp. The
DB Arc is cloned before the last sample. A change in date or three-hour
bucket enters 0x2d46820, detaches the returned handle, and updates the
retained timestamp. The failed spawn fixture reaches the std thread
panic before that store.

## Rust comparison and fixture boundaries

[CatchupEngine115](../../../src/node115-abci/src/catchup_apply_115.rs)
owns the compact engine and exposes the poll route. The existing
node115-abci lockfile is unchanged. The module privately reuses the
node115-base map and equal-length join. The caller owns the action
vectors, borrows the Arc batches, and returns the typed groups. The
projected shared height is single-owner. Hook implementations supply
opaque exchange work. The typed result exposes guard, length, height
and post-step errors with stores made before failure. Missing clocks
or guards are fixture errors. They have no native panic attribution.

* [vectors.tsv](vectors.tsv) contains 39 constructor/application observations.
  The field after the final tab holds outcome, event sequence, height,
  round, counter, freeze, action tag and index, bucket marker, current and
  previous clocks. Events B, Q, P, Xn and E denote advanced bucket, queue,
  pending item, n prepared batches and end. Result ok/n/b carries the
  group count and the change bit.
* [selector.tsv](selector.tsv) covers 42 separate selector entries.
  It records status, event sequence, daily-tar dispatch, retained time,
  raw history and linked history. A star marks the inserted or replaced
  value. R, P and F denote raw, periodic and freeze. H, D, C, V and M
  denote cleanup hour, directory clock, cleanup call, visor clock and
  maintenance clock.
* [Rust integration tests](../../../src/node115-abci/tests/catchup_apply_115.rs)
  compare all 39 poll observations and 41 selector observations. The
  remaining selector observation injects a failed thread spawn beyond
  the Rust dispatch boundary. Additional Rust tests cover repeated
  application and incomplete legacy fixtures. [summary.json](summary.json)
  records body digests, reached helpers, source locations and 23 changes
  to individual instruction bytes in private interpreter overlays.

The interpreter uses a synthetic heap and stack, fixed-size descriptors,
stub allocators, memcpy/memmove, clock and timer hooks. A registration
hook supplies the inherited constructor prefix. Queue removal, individual
pending work, bucket side effects, batch execution and end work use typed
fixtures at 0x3bed8a0, 0x27048a0, 0x2bdf8f0, 0x22ed710 and 0x22ed900.
The selector uses distinct markers for externally returned raw and linked
digests. It checks the linked tuple's input bytes, height and mode.
Serialization, formatting, cleanup, visor, thread creation and detach
are observed handoffs. No file, hash, timer, thread or network effect of
those routines is claimed. The Rust test compares history membership and
propagation of the returned linked value, not the digest algorithm.

## Reproduce

From the repository root, with the pinned artifact at
`artifacts/node/115/hl-node`, Python 3.12 standard library and Rust 1.95.0.

```sh
p=research/work-items/RE-009-node115-abci-catchup-transition
python3 -B "$p/verify.py"
python3 -B -m unittest discover -s tests -p test_abci_catchup_transition_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test catchup_apply_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`--write` on verify.py regenerates both TSVs and summary.json. The verifier
checks the ELF digest before parsing, uses tools/x86_115.py, and requires
each control to alter the observation or fail a boundary assertion.
[offline.log](offline.log) records the Linux run. No byte mask, native
equivalence, full helper coverage, progress gate or new window is claimed
here. The non-mode-2 arm inside application, allocator failures, unwinding,
scheduling races and the worker internals remain outside these comparisons.
The next question is how the non-mode-2 application advances and prunes its
two watermarks before entering this selector.

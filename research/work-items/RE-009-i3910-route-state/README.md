# RE-009 #3910 · Can the archive constructor discard a put through an Empty tracker entry?

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The local reference was `1a44c5446b56342ae2f52e78b93bf332fdf78dd0` with
the Storage integration in progress. The offline Linux checkout used
`7f21f18d2f99514a8d8d5c84635931ecb883bada` and the same verified image.
Addresses are ELF VAs. Field offsets are decimal unless marked with 0x.

**The RPC constructor initializes all three trackers as absent.** A normally
returning write on this group reaches the batch submit call after the put.
This holds with the optional table writer enabled or disabled. The
[private block study](../RE-009-i3910-archive-private/) and
[forwarder](../RE-009-i3910-archive-forward/) left open the case of a
present tracker containing an Empty entry. That case requires a different
input state. The observations here cover the group as constructed and passed
through the selected paths, subject to the ownership assumptions below.

## Constructor and dispatch

The [flag mapping](../RE-008-output-flags-path-115/) identifies the input
byte at RSI+0x23 of 0x51cf360 as `serve-evm-rpc` on its two mapped poller
paths. The replay follows that byte through R14B and the stack spill at
RSP+7 to both tests, 0x51d0490 and 0x51d06db. It starts from this argument,
without assuming how a running deployment sets it.

* Zero reaches 0x51d06e4. The first qword becomes 2 at 0x51d0737 and
  the writer at +8 uses `evm_block_and_receipts` from 0x91fd49. The
  [event callback](../RE-004-event-route-115/) at 0x51fc3e0 sends that
  variant to 0x4e39e40, then releases the event. It skips the database group.
* Nonzero reaches 0x51d0499. The caller opens kind 23 at 0x51d04e1 and
  supplies its address in RDX to 0x5b57a00. That function opens 21 and 22,
  then copies 248 bytes from each of the three routes. The final copy
  uses the incoming third route. A generic invocation with a different
  third argument would need a separate proof. The first qword of this
  group comes straight from kind 21. No additional tag is prepended.
* At 0x51fc3f5 the callback compares this qword with 2, then its low dword
  with 3. A 3 goes directly to event release. Neither constructor branch
  observed here produces 3. Zero passes the 992-byte event to 0x5b57860.
  A synthetic group tag 1 also passes this test.

| Kind and prefix | Router | Group offset | Call in forwarder | Table body | Put | Submit |
|---|---|---:|---|---|---|---|
| 21 EvmTxs · Et | 0x57c58d0 | 0 | 0x5b57973 | 0x57c5120 | 0x57c5585 | 0x57c573d |
| 22 EvmBlockNumbers · En | 0x57c6110 | 248 | 0x5b57909 | 0x57c49f0 | 0x57c4e34 | 0x57c4fc2 |
| 23 EvmBlocks · Eb | 0x57c5cf0 | 496 | 0x5b579af | 0x5828a30 | 0x5828d8b | 0x5828e9a |

These router assignments come from the observed calls. The
[constructor order ambiguity](../RE-009-i3910-constructor-order/) for
independently predicting the addresses of the two interchangeable copies
remains. Both have the same tested decisions. See the
[shard placements](../RE-009-i3910-shard-placement/) for the compiled
comparisons and the [DbKind model](../../../src/node115-db/src/db_hub.rs)
for the inferred names.

## Why tag zero survives

Each router misses mask 0x31ffeff and hits 0xe00100 for its selected kind.
The shard selector becomes 1 (RPC). On the initialized path the unsigned
comparison at router +0x3a jumps to +0xcc for kinds above 20. On normal
return from the Once call at +0xbc the comparison at +0xc2 branches to
the tree arm only for kinds at most 20. Both paths here execute
`xor eax,eax` at +0xd2, then store the zero qword at RSP+0x38. The load
at +0x29f and store at +0x2ad transfer it to route +0. The live table
begins at +32 with length 2 at +48, shared handle at +56 and original
kind byte at +64. The other bytes of an absent tree have no inferred value.
As a control, selector 8 would also choose RPC yet write tree tag 1
on either path. This is a hypothetical selector at these call sites.

The earlier [recorder construction](../RE-005-node115-bridge-request-mutation/ledger-recorder-constructor/)
substituted markers for the database routers. Here the first word is bound
to the actual return stores. The caller saves that word in RBX and copies
the next 176 and 736 bytes at 0x51d0522 and 0x51d053a. Stores at
0x51d0803, 0x51d0820 and 0x51d0838 restore those pieces at offsets
0, 8 and 184. The 920-byte copy at 0x51d09c7 transfers the whole group.
Subsequent direct output stores start at +920 or later.

Both pollers pass their +0xb30 through slot 0x64e7428. The
[reader projection](../RE-009-node115-archive-index/) at 0x232e7d0
reads only offsets 40, 48, 56 and 64 relative to each route and clones
the shared handle. It leaves the tracker with the owner. On the recorded
handoff, copies at 0x2aec3da or 0x2cb79fa and 0x5a6c0a1 preserve the
0xb70-byte result. At 0x548d705 the result enters a temporary at
RSP+0x7e0, inside an image copied from RSP+0x20. This yields +0x7c0 in
the 0x4e38-byte box. The [runner](../RE-008-output-setter-state-115/)
stores that pointer at context +0x450, or runner +0xb00.

On the [consumer side](../RE-017-abci-block-root-115/), 0x4fcb77c
passes runner +0x6b0 through 0x56186c0. At 0x5a06727 the engine takes
the address of context +0x450. The calls at 0x5486d62 and 0x548726d
pass the dereferenced pointer to 0x5601e50. At 0x56021f6 it adds
0x7c0 and saves that address at RSP+0x1f8. The call at 0x56048c2
uses this address as the callback receiver. The replay checks selected
copies and spills and scans the indicated producer and consumer spans for
overlapping direct stores. Matching offsets across dispatch assume that
this consumer is using the constructed owner. Scheduling and all possible
aliases across intervening calls remain outside the proof.

## Optional writers and database branches

Each router reads the configuration byte at +72 from the object reached
through 0x64e0918. The writer condition uses unsigned byte subtraction
by 10, a bound of 23 and mask 0x41fe01. The separate kind check accepts
21 through 23. For those kinds, configuration values 10, 19 through 26
and 32 suppress the writer. All other byte values select the `dhs/`
formatter followed by the daily and hourly constructors. These are
predicates over input bytes. The actual byte and the validity of every
possible configuration are unknown.

The suppressed writer stores i64::MIN at **route +72**. On successful
creation, 0x1546700 rejects a negative name length and stores the
nonnegative word at 0x1546942. The hourly conversion copies the
176-byte writer. Its byte +170 starts at zero. The separate writer
at **group +744** is always constructed on the successful RPC path
using the literal at 0x93ed59. The constructor sets its byte +170 to
one, as does the standalone alternative. The forwarder skips this
writer only on signed overflow of zero minus its first word. The
observed first word passes. The four [rolling helpers](../RE-009-i3910-archive-lines/)
update the internal buffer at writer +72 and fields at +152, +156,
+164, +168 and +169. The direct stores stay within the writer. The
meaning of +170 and successful file output are separate questions.

The forwarder first sends the receipt line, then the number mapping,
then one transaction mapping per 336-byte row, then the block. The
first two tables receive non-null stack references even at height or
index zero. Their tracker comparisons at 0x57c4a3e and 0x57c516b,
and the block comparison at 0x5828a6c, require route tag 1. Zero
bypasses lookup and clears the entry pointer. For the number mapping
the pointer goes through R15, RSP+8 and RDX. The other two use RBP.
On these paths no direct route store enables a tracker. The optional
line call depends on the sign of the writer word. Either choice
rejoins before the put.

After the put each kind misses 0x1fffe5 and hits 0x1fe00000. The
null pointer jumps to submit with the shared handle advanced by 16.
The submitted batches are separate. For a synthetic **non-null**
pointer, entry tag 0 (Empty) reaches destruction via 0x64e6f80,
tag 1 reaches submit and tag 2 takes the update arm before submit.
This distinction rules out treating the absent tracker as an Empty
entry. The replay addresses submission attempts. It leaves I/O errors,
encoded value validity, atomicity and durability open.

## Offline replay and limits

From the repository root with Python 3.12.3, Capstone 5.0.7 and
pyelftools 0.33, run

```sh
p=research/work-items/RE-009-i3910-route-state
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/prove.py"
```

[prove.py](prove.py) uses the repository FDE reader, checks the image
digest, disassembles 27 complete unwind extents and compares selected
raw instructions, literals and resolved operands to [records.txt](records.txt).
The direct-reference census scans every byte of .text for E8, E9,
FF 15 and FF 25 candidates to the selected addresses and slots and
checks .rela.dyn. The eleven hits decode as calls. This does not
exclude computed transfers. FDEs bound the scan and convey no additional
coverage credit. No comparison bytes are masked. The captured ELF is
never executed.

The control-flow checks follow direct branches on successful construction
and ordinary returns, using the indicated tag, prefix, allocation and
selector facts. They preserve both outcomes of unrelated conditions in
the selected router and store paths. They assume the SysV register
contract, ordinary memcpy, valid Rust ownership, no unobserved alias
writes and returning callees. Explicit store checks are local to the
named registers, spills and fixed displacements. Exceptional paths and
a whole-program proof of lifetime invariants remain open.

The [Linux log](offline.log) includes the writer predicate cross-check
over 29 kinds and 256 bytes, nine synthetic entry cases and fifteen
separately re-decoded one-byte mutations rejected after the digest
check. The controls change the flag, selector, copy offsets, thresholds,
writer mask or slot, pointer spill, branch direction, post-put mask and
submit target. The local and Linux records agree. No registry or
milestone change is requested.

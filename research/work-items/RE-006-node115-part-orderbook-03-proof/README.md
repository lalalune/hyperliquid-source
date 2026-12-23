# RE-006 #3915 | Perpetual tag 4 across the two clearinghouse checks

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7f21f18d2f99514a8d8d5c84635931ecb883bada. Worker part-orderbook-03.
The tested source hashes are in tests.txt. The submission identifies the resulting commit.

## Scope and prior evidence

The [TWAP packet](../RE-010-node115-twap-tag4-cleanup/README.md) assumes
successful bounds checks and excludes unwind. The [release](../RE-010-i3919-exchange-flush-records/README.md)
and [iterator](../RE-010-i3919-exchange-iter-records/README.md) comparisons
cover individual destructors. The [clone cleanup](../RE-010-i3919-exchange-flush-cleanup/README.md)
covers another arm. The missing link here is which owner survives each check
and where the iterator resumes during cleanup.

No address seeds. The base catalogue has no registered implementation window
in 0x2419810..0x241a3c0. Raw differing bytes / extent in registered helpers
are 71/1213 at 0x2429210, 80/1213 at 0x282c3a0, 8/54 at 0x2439fc0,
24/194 at 0x2822f50 and 72/1226 at 0x2776340. These are catalogue raw
counts before placement. Prior placement evidence remains intact.
No new registerable byte window, mask, placement, gate or compiler identity
claim. All instruction hex in offline.txt comes from the authenticated ELF.

## Observed control flow

* At 0x2c2f468 the producer writes the negative sentinel at +0x80 relative
  to the tag at stack+0x1a0. The 696-byte copy and count one precede the
  call at 0x2c2f4e5 with RSI from R13 and RDX from R14.
* The flusher saves RDX in RBX, replaces the queue with (0,8,0), saves
  the old end at stack+0x48 and +0x58 and skips both checks on zero length.
  RBP points one stride past the current record. At 0x2419927 the unsigned
  comparison uses R14 (entry RSI) and [RBX+0x7d0]. Success selects
  [RBX+0x7c8] + index * 0x510. For word 0x156 the 0x44e0810 helper
  takes the >0xef, <=0x15f, adjusted 0x66 > 0x19 path to the return.
* The tag minus two selects slot 2 at 0x5ec98c. At 0x2419a27 the
  flusher copies 184 bytes from stack+0x668 to +0x3b0, writes tag 4 at
  +0x3a8 and clears the flag at +0x10. At 0x2419b45 it compares the
  saved index against the count again. Success reaches 0x2419bac after
  a 696-byte copy. The loop restores RBX and R14 on its back edge.
* Both JAE targets save the current tag at stack+0x28 and the advanced
  cursor at +0x38. Each passes word 0x156, the 43-byte Result unwrap
  message and a distinct location to the same relocated call slot.
  The zPLR FDE gives LSDA 0x219a60. Decoding the call-site table gives
  two cleanup entries with action zero. The location paths resolve via
  R_X86_64_RELATIVE to l1/src/dex_registry/clearinghouses.rs.

| Failed comparison | Location | Call | Landing pad | Current owner |
| --- | --- | --- | --- | --- |
| 0x2419927 | 17:33 | 0x241a1b8 | 0x241a230 | source payload |
| 0x2419b45 | 11:29 | 0x241a17a | 0x241a2a1 | converted record |

The first pad reaches 0x241a264, derives 4 - 2 and sets the low flag byte
to one. The second calls 0x2429210 on stack+0x3a8, retaining the zero
flag and saved slot from conversion. Both dispatch through 0x5ec9b0[2]
to 0x241a2e9. Zero bypasses 0x2439fc0. One calls it on stack+0x668.
Its payload-relative +0x10/+0x18 are record-relative +0x18/+0x20.
Both arms conditionally release the first buffer via 0x64df4a0 and
skip the negative second descriptor, as do the normal and tail arms.

At 0x241a355 the iterator at stack+0x30 goes to 0x2822f50. Its
(end - cursor) >> 3 times the modular inverse of 87 yields the remaining
696-byte record count for valid storage. It calls 0x2776340 in ascending
order, then releases storage for nonzero capacity. Next come the original
queue helper at 0x242a4e0 and the transfer to 0x63f0a50.

## Rust projection and boundaries

Only src/node115-twap-tag4-cleanup/lib.rs changes outside this packet.
The standalone 2024 crate has no external dependencies. Record owns an
optional boxed slice. Both the existing drain_tag4 and new
drain_perpetual_tag4 share a consuming loop. Moving the first allocation
between two checks models the flag transition. Rust unwind drops the
current owner before the detached iterator. The original successful API
keeps both routes. tests/adversarial_115.rs stays unchanged.

unsigned_bounds_and_detach covers empty allocated storage, zero count,
equality, usize::MAX, last valid index and equality on the second read.
second_record_failure_drops_one_owner_then_tail uses the same loop with a
drop observer. Converted ids add ten. On failure at read three the expected
sequence is [10,1,2,3], on read four [10,11,2,3]. The advanced cursor
excludes record one from the tail in both cases. These are conditional
CFG tests. Changing the reader between checks is a control. No evidence
shows a count change or either panic in a valid producer execution.
The model assumes returning destructors and unwind-enabled panic.
It omits actual registry contents, error formatting, other tags, aborts,
outer transaction effects and order matching. No captured execution.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on the base. Offline
debug and release passed 4 unit and 3 integration tests each on Linux
x86-64 Rust 1.95.0. Full suite and integration remain with the reviewer.

Proof of change: The base always drained successfully. Replay below checks
the FDEs, LSDA, signed table entries, ELF relocations, guard and drop flag
against #115. The log diff also checks the selected instruction sequences.
Three in-memory corruptions after digest verification change JAE to
JA (equality now passes), the cleared flag to one and the second pad ULEB
low bit. Each must fail its own check.

Runtime logs: [offline.txt](offline.txt) and [tests.txt](tests.txt).
Run from the repository root with Python 3.11+, Capstone 5.0.7 and pyelftools 0.32.

```sh
set -eu
p=research/work-items/RE-006-node115-part-orderbook-03-proof
s=src/node115-twap-tag4-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/ob3.raw
diff -u "$p/offline.txt" work/ob3.raw
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/ob3-target"
rustc +1.95.0 -Vv
sha256sum "$s/lib.rs" "$s/tests/adversarial_115.rs"
cargo +1.95.0 test --quiet --locked --offline -j2 --manifest-path "$s/Cargo.toml" -- --test-threads=1
cargo +1.95.0 test --quiet --locked --offline -j2 --release --manifest-path "$s/Cargo.toml" -- --test-threads=1
```

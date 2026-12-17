# RE-001 | Wallet call sites at the action boundary

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with local work.
Static analysis and offline Rust tests with synthetic callbacks.

The [Foundation inventory](../RE-001-node115-foundation-closure) contains
23 FDEs referencing wallet locations. This packet separates 22 callers of
one common operation from the outstanding 502-byte callee at `0x1588750`.
The callers all use `base/src/wallet.rs` line 38 column 55 on the same
unwind path. The callee has a different location at line 31 column 66.
I allocate the whole caller windows to action-wire because the payload
selection, fallback and failure precedence belong to the action interface.
The shared inline wallet behavior is measured within those windows once.
Original module ownership remains uncertain.

## Incoming edges and checks

[Earlier evidence](../RE-005-node115-rmp-signable-chain-top) establishes the
dispatcher and fallback. The [checker](verify.py) pins the complete dispatcher
at `0x36c5350`, reads 92 signed displacements at `0x79b290` and checks the
slots for 21 distinct arms. The input index is the leading word minus
`0x86`, with underflow redirected to index 20. The observed table span
covers words `0x86..=0xe1`. No upper bound check was observed. These are
in-memory values. No mapping to external tags is assumed.

Each arm advances the payload pointer by eight, passes the low byte of the
third argument and rejoins at `0x36c562c`. A zero result tag takes the
original input and saved parameters to `0x36aaf10`. The other branch copies
72 bytes from result offset eight. The 71 default entries enter the fallback
directly. This explains why local failure can still produce output.

For 20 arms the first failing predicate in this order selects the 16-bit
code written before dropping the failure. Offsets are from the advanced
payload pointer and the unchanged fourth argument respectively.

| Code | Predicate |
| --- | --- |
| 0x93 | Third argument byte differs from the payload flag |
| 0x15 | Bit zero at context +24 is set |
| 0x60 | Payload word differs from the 64-bit word at context +16 |
| 0x90 | Leading 64-bit context word is nonzero |

[Records](records.json) give every flag and word offset and producer call.
Tag `0xba` first calls `0x3c267e0`, then checks only the byte at temporary
+72 and the word at +64. The adapter stores the input byte and the context
word back at those offsets on the observed return path. The negative cases
for this arm inject a changed projection to test the retained comparisons.
They do not prove that natural input reaches either failure. The fallback
instead owns an 88-byte temporary with a one-byte allocation, a 32-byte
block, 1337 and 24 cleared bytes. Its allocation is freed on return and
on unwind from either the producer or consumer.

## Shared wallet operation and limits

A producer returns a tagged result. On success the caller copies 32 bytes
from +1 to an aligned temporary and passes it to the operation reached
through `0x64e1390`. On failure it copies a 24-byte error from +8, supplies
the 43-byte unwrap literal, the vtable at `0x647dcd0` and the wallet
location to `0x1680c30`. The unwind path drops the error via `0x3f41600`.
[wallet.rs](wallet.rs), [driver.rs](driver.rs) and [backend.rs](backend.rs)
model this boundary. The input construction, projection, producer,
consumer and error destructors use test callbacks. The payload prefixes,
context names and error storage are layout hypotheses. The tests use
neither keys nor a node process.

One initial single-crate comparison for `0x442d480` had the same length
but prepared the output pointer after the block copy. Separately compiling
the wallet operation before ThinLTO reproduces the order. The extended
`0xd1` arm also needs the check inlined before choosing the word load order.
The first fallback probe compared the tag with zero and used the opposite
conditional branch. Calling the shared operation reproduces the compare
with one and the equal branch.

Two builds reproduce 5,240 bytes in 22 complete FDEs after masking only
223 four-byte ET_REL operands. 4,383 bytes agree raw. All 4,348 unmasked
bytes agree. The checker tests each relocation destination and independently
compares 796 bytes of exception tables. No data, vtable, producer, consumer,
destructor or full component identity is claimed. The [object bytes](rebuilt.hex)
and [offline output](validation.txt) include the 22 cases per build, including
all 16 combinations of the four ordinary failures, high-bit controls,
synthetic error drops and consumer unwinding.

## Replay from the repository root

```bash
p=research/work-items/RE-001-node115-foundation-wallet-gates
rate=research/work-items/RE-001-node115-foundation-occurrences
for i in a b; do
    w="$PWD/work/wallet-$i"
    CARGO_TARGET_DIR="$w/rate" cargo +1.95.0 build --manifest-path "$rate/Cargo.toml" --release --offline --locked
    bash "$p/build.sh" "$w/out" "$w/rate/release/deps"
    python3 -B "$p/verify.py" "$w/out"
done
```

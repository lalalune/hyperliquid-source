# RE-005 #3917 bridge epoch lookup through action return

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 444c6232875fc01bc2074552b5c4ba49d17fd831. Static interpretation
and independent Rust comparison. No captured program executed.

## Reproduce

From the project root with Python and rustc versions in trace.log,
tools/x86_115.py and the existing src/bridge/Cargo.lock.

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-epoch-return
python3 -B "$q/replay.py" | diff - "$q/trace.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui

Proof of change: The preceding withdrawal-action-return comparison
supplied signer bytes. New src/bridge/tests/withdrawal_epoch_return.rs
compares withdrawal_signer_image, FreshWithdrawalState::finalize and
write_finalization_result to three joined target bodies with no call
stubs on these paths. Exposing both images catches key corruption even
when the ultimate action error stays 0x94.

Runtime logs: trace.log gives ELF VA FDEs, RELATIVE slots, the union of
visited instruction bytes and 29 ordered pairs of 112-byte outputs in hex.
The interpreter initializes the action destination to a5, state scratch
to 33 and signer scratch to an index pattern. At 0x44d7b65 RDI is
rsp+0x60, or interpreter STACK_TOP minus 0x430 after the action and
state frames. These paths preserve that region through return.

The history at Exchange+0x3f08 uses a null tree or one leaf of height
zero with count at +0x272, key at +0x218 and value at +0. The active
epoch read from history+0x58 is 2^63+7. A key of 7 or active+1 misses
(0x9b with +8 cleared). Equality with an empty validator collection
gives 0x2b. The singleton ring has a 104-byte entry with key bytes
00..1f and signer at +0x40. Flipping each address byte individually
also gives 0x2b. Exact equality writes the key at +2, then the empty
request tree returns 0x94 with state padding. Unread fields are filler.
These are synthetic layouts for the visited loads only.

Test results: Debug and release each matched 6496/6496 bytes. Six
in-memory interpreter mutations changed results, covering epoch offset,
clear value, nonmember tag, signer tail, upper key half and miss tag.
Assignment make verify failed on the unrelated packet digest for
src/exchange/src/perp_trade_limits.rs.

## Limits

No production behavior change in this increment. No vote, nonempty request
lookup, deeper tree, native execution, compiler comparison, masks,
registration or gate claimed. Next check a wrapped ring with duplicate
signer addresses to discriminate selection order.

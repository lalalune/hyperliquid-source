# RE-005 #3917 bridge withdrawal signer across two wrapped rings

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2025a008eea7c75fe71ffba138fb8cc8da50c96d. Static observation and
bounded Rust comparison only. No captured program execution.

## Reproduce

From repository root with tools/x86_115.py and src/bridge/Cargo.lock.
Python and rustc versions and offline Cargo flags are in trace.log.

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-signer-ring
python3 -B "$q/replay.py" | diff - "$q/trace.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui

Proof of change: withdrawal-epoch-return reached singleton validator
storage in an epoch tree. New src/bridge/tests/withdrawal_signer_ring.rs
compares withdrawal_signer_image with signer VA 0x36ca5b0 (RELATIVE
0x64e6478) including the real direct call at 0x36ca66f to 0x4551810.
Runtime logs: trace.log contains exact FDE bounds, visited instruction
bytes, ordered result images and corruption outcomes.

The history header stores capacity, pointer, head and length as four
u64s. 0x36ca678 checks the returned logical index, then scales the
wrapped index by 56 and skips the epoch word. The nested header drives
two spans at stride 104. Three matching addresses straddle the split
when the head is 5. The compare at +64 and +80 distinguishes the final
address byte. 0x36ca838 resumes scanning after saving both key halves.
With keys differing only at byte 31 within each epoch, suffix zero
selects index four. Reversing key order selects key ending in zero,
so last match agrees with Rust max only under the key order assumption.
Unsorted storage is a negative control outside the logical model.

Test results: all 5 x 7 head combinations matched the contiguous
baseline for eight unsigned epoch probes and four signer probes
(1120 comparisons of 112 bytes). Debug and release each matched the
32 distinct input cases byte for byte, 3584/3584 including initialized
0xcc scratch. Five interpreter bit changes affected output (address
tail, upper key load, destination offset, nonmember and miss clear).
No masks. No production change, native compiled identity, tree iterator,
registration or full gate claimed. Next compare the validator tree
iterator on the same logical inputs.

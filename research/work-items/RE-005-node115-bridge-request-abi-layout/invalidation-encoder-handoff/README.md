# RE-005 #3917 Bridge tag 7 tuple at ABI encoder entry

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on e640d27065b6e198c0e5ab925b3a8ab660f7132f. MIT independent Rust.

## Reproduce

From the repository root with Python assertions and Rust 1.95.0, default
linker and offline dependencies. Only the independent Rust runs natively.

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout
p=$d/invalidation-encoder-handoff
bash "$p/run.sh" >work/handoff.log
cmp "$p/offline.log" work/handoff.log
for x in token-storage unwind-cleanup native-array; do
    bash "$d/invalidation-$x/run.sh" >"work/handoff-$x.log"
done
sha256sum -c "$p/MANIFEST.sha256"
~~~

## Evidence

Change types: non-ui
Test results: 16/16 traces at each of opt 0 and 3. All five instruction mutations changed the observations. Two runs produced identical logs.
Proof of change: src/node115-bridge-request-abi/src/invalidation.rs previously exposed the nested array and final bytes separately. encoder_input models the enclosing allocation and the owning slice passed to the encoder.
Runtime logs: [Static comparison](offline.log) and [regression checks](regression.txt).

ELF VA 0x4526c36 calls 0x44e6c40..0x44e6de4 (exclusive).
Record 56 bytes from RSI for three synthetic dispatcher calls. The
first header points at invalidateWithdrawals, the second describes
the clone consumed at 0x44e6c88, and +48 is the scalar. The 120-byte
allocation precedes conversion. A null result selects (8,120) via
0x64df490 at 0x44e6d52, distinct from the inner 0x64df498 path.
At 0x44e6cfd the slot 0x64e0140 resolves to 0x169e350. RDI retains
the output address. RSI names tags 6, 8, 4 at stride 40 and RDX is 3.
The final payload has the scalar in its low qword and 24 zero bytes.
Names and ownership are inferred from stores and the subsequent drops.

## Comparison and limits

Replay with synthetic allocation hooks from the RE-011 ABI harness.
Compare the slice, events and all allocated bytes with a5 stack and heap
fill, no masks. Padding agreement depends on that fill. Include spare
capacity, empty through 32 messages, failure at each allocation for
three messages, and both sides of the inner capacity limit without
large allocations. Overflow excludes unspecified RSI. Change both
outer tags individually, the scalar displacement, slice count and
error alignment. Previous checks matched 8504 bytes, 18 storage and
50 unwind traces per build, with 21 Cargo tests per profile.

No encoding internals, allocator implementation, native execution,
compiled identity, registration or gate claim. Next compare recursive
releases after normal encoder return.

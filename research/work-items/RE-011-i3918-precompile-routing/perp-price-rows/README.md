# RE-011 #3918 HyperEVM price rows for 0806 and 0807

Component evm. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 357d1decb3879ee381af898cff97bd0456bd8129.
Independent implementation in src/evm/src/precompiles.rs.

## Reproduce

From the project root at this packet commit with the logged tools,
cached locked dependencies and no captured execution, run

```sh
q=research/work-items/RE-011-i3918-precompile-routing/perp-price-rows
bash "$q/replay.sh" >work/prices.log && diff -u "$q/offline.log" work/prices.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Copy the packet to the reference checkout and run bash "$q/check.sh"
with both streams captured to reproduce before.log (panic PID varies).

## Evidence

Change types: non-ui
Test results: 207118 new comparisons, 89917 prior dispatch controls and 38 cargo tests per debug and release profile.
Proof of change: prior external sentinel disagreed on all 207118 examples. Both callbacks now resolve from snapshot state with zero mismatches.
Runtime logs: before.log and offline.log contain input hashes, tests, FDEs, relocations and raw static disassembly. Only locally built Rust runs.

The dispatcher at ELF VA 0x38be477 passes context in RSI (see
read-context-dispatch). Table slots 0x646e5d8 and 0x646e5f8 resolve
to the two complete FDEs logged here. Both gate 1000+33*n and
n<=2000 before loading context+8. Calls at 0x38e7765 and 0x38e8eb5
reach the uint32 decoder from read-abi-integers. Anything except
tag 12 yields the overlapping immediate stores spelling Invalid input.

At 0x38e8f86 multiply by 0xd1b71759 and shift 45 divide the
zero-extended index by 10000. The bound at state+16 guards the
group at *(state+8)+1296*quotient. At 0x38e90b0 the remainder is
checked against group+16. Either failure constructs tag 100 with
the entire ID at +8. Signed table words logged by vectors.py
reach 0x46de4ca then (via 0x64e28a0) 0x46f289a, decimal formatter
0x46dd620 and literal 0x4481ef. The normal error triple bypasses
the output gas check. A second vector length at group+344 guards
*(group+336)+96*remainder. Loads 0x38e79bf and 0x38e910f select
+32 and +0 respectively before bswap and the 2056+33*n check.

## Implementation and comparison

The static oracle extracts both addresses, divide parameters, lanes
and range text from the pinned ELF. Synthetic group lengths 2,0,4
and byte ramps distinguish groups, stride, lane and byte order.
95310 IDs across both keys include every value through 30001,
sampled large quotient transitions and u32::MAX. Additional tests
sweep lengths 0..2001, four gas limits, each padding bit, truncated
qwords, invalid pointers and a short price vector. Replay adjusts
the old oracle's external list in temporary storage only.

## Results and limitations

Group and market names are inferred. An immutable capture makes
the repeated group lookup stable. Missing bytes and native bounds
panic paths return Unavailable. No allocator, unwind, native ABI,
whole-body byte comparison, masks, registration or gate claimed.
Seventeen callbacks still use the external handoff. Next check
malformed integer errors in the generic fork_state dispatcher.

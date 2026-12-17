# RE-006 #3915 · Orderbook row conversion and scratch ownership

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2b806ec457ac3b24c0595ef4a16eda4095be8093.

## Evidence

Change types: non-ui

Proof of change: The old scale API collapsed both invalid price paths into
Status(0x69). A caller could not select a buffer from that result alone.
Admission::convert_row in src/node115-order-group-admission/src/conversion.rs
retains the failure origin and carries a single slot through scaling, market
lookup, client ID, route, adjusted tick, notional, activation and band checks.
Valid rows reach the success stores. The original numeric API still projects
both errors to the same code. Independent Rust, unchanged dependency graph.

ELF VAs, text file offset VA minus 4096. Inside 0x517b760..0x517c03d,
0x517b9cd and 0x517ba25 write only the destination word. The trigger
helper 0x593d920 writes its word to RSP+96 and 0x517ba8d branches to
0x517bbe7 on failure, copying all remaining payload bytes. On success
0x593d9fa wrote the quotient at slot +8. Input bytes 1..8 loaded at
0x517b863 feed a right shift by 56 at 0x517ba98. Thus 0x517baa1
overwrites only the quotient low byte with row[8], while 0x517baa5
stores the original quotient at slot +0. The market call uses that
same slot. Its status-only failures preserve bytes 2..15. The client
store at 0x517bb49 replaces 16 bytes only after lookup succeeds.
Notional and band reuse RSP+96. All three later failure branches
target 0x517bf81. Inactive bytes describe initialized synthetic inputs
and have no assigned business meaning.

## Reproduce and results

Test results: From repository root on Linux x86-64 with rustc 1.95.0
run the following. All four focused scripts passed, including clippy.

```sh
p=research/work-items/RE-010-node115-order-group-admission
for q in row-admission trigger-tick band-terminal price-sequence; do
  bash "$p/$q/check.sh" || exit 1
done
```

Runtime logs: offline.log retains FDEs, relocation checks, focused raw bytes,
Capstone version, source and lock hashes, and 21 tests per debug/release
profile. Static Python expectations compare all 112 output bytes plus
the cap call weight for 8064 cases per profile, ten statuses including
106 successes. Sending trigger failure to the local destination changes
648 cases. Omitting 0x517baa1, 0x517baa5 or client copy changes 378,
437 or 281 cases respectively. No masks. See sibling trigger-tick for
numerical proof, market-lookup and band-terminal for helper branches.
Only reconstructed code executed. make catalogue-check reported stale
shared README.md on the base, left to the coordinator.

## Limits

One resolved asset, precision six in the differential matrix, synthetic
account sentinel, injected cap and fixed mark. Caller must supply coherent
metadata, Boolean flags, prior scratch and exemption constants. No native
allocator, account traversal, compiler window, full gate or runtime claim.
Next trace the asset resolution and 0x67 / 0x19c branches before scaling.

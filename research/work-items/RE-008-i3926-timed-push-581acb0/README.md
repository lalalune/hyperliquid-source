# RE-008 #3926 · Second queue send in the consensus server worker

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline af2f3f58c4. Can a timestamp and shared buffer explain the
second queue stride, allocation, copy and unwind release at 0x581acb0?

## Observations

Addresses are ELF VAs. The RELATIVE slots at 0x64b8f00 and +24 bind the
paired future destructor 0x5a3abe0 and poll [0x5a7d380,0x5a7dcdb).
The latter references node/src/consensus/server.rs 172:36. After receiving
a vector it calls through 0x64e0990 at 0x5a7d628, allocates 40 bytes,
writes two counts of one and moves the vector into the remaining 24.
The label at 0x93b741 reads `tx_hash_to_seq_num insert`. The 0x4f1e2d0
call at 0x5a7d7be precedes a saturating increment at future offset 0xc8.

* The first send clones ownership with a locked increment. The sender
  at +0x50 pushes a zero and the shared pointer at 0x5a7d83b → 0x581b0c0.
* Between sends, the worker uses zero seconds and 70,000,000 ns at
  0x5a7d8f4, calls through 0x64e0f78 and conditionally through 0x64e0aa0.
  The fallback combines 0x7fffd6de with the eight bytes at 0x4679d4.
  The probe's chrono 0.4.38 overflowing_add_signed, add_days and
  NaiveDateTime::MAX agree on these operands and the full fallback.
  See also RE-008-i3926-heartbeat-setup-5a71ee0 for the same slots.
* The sender at +0x78 passes a 24-byte value at 0x5a7d9d7 → 0x581acb0.
  Stores at 0x5a7d9b1, 0x5a7d9b8 and 0x5a7d9c0 write 4, 8 and 8 bytes
  at offsets 0, 4 and 16. The last is the original shared pointer.
  Both closed paths use Arc slow release through 0x64e4cb8 and undo
  the respective auxiliary count. The worker loops at 0x5a7da7c.

The complete .text FDE [0x581acb0,0x581aeae) reserves a slot by locked
xadd, masks the low five bits for the position, and compares the aligned
index with the block header at +0x300. On growth it checks the unsigned
boundary MAX−32 before adding 32, allocates 0x320 bytes and attempts to
install the successor at +0x308. At 0x581ae2e the destination is scaled
by 3×8. The last word is copied before the first sixteen bytes, then the
ready bit at +0x310 is set atomically. Allocation and overflow paths
share the landing pad at 0x581ae85. It releases only the pointer at +16.

## Implementation and comparison

The MIT send.rs probe uses the existing batch-18 Frame and Bytes model,
the locked net-utils dependencies and two metered sends. The two direct
call relocations in dispatch select distinct Rust functions. The probe
models the timestamp as now plus 70 ms capped at chrono's maximum. This
is an inference. The compiled date calculation has an extra range check.
No equality claim covers dispatch, the complete poll, the hash computation,
the map insertion, wake callbacks or the exact application types.

| VA | Bytes | Raw equal | Equal outside fields | Placed |
| --- | ---: | ---: | ---: | ---: |
| 0x581acb0 | 510 | 489 | 482/482 | 510 |
| 0x581b0c0 | 488 | 466 | 460/460 | 488 |
| 0x5a8e7c0 | 57 | 51 | 49/49 | 57 |

Only the first row adds coverage, as vendored Tokio 1.53.1. The other
two are previously registered cross-checks. In the first row five
GOTPCREL, one PC32 and one PLT32 field each have width four and addend
−4. The checker verifies the symbol roles, target slots, overflow location
(block.rs 361:36), resume PLT and placement. The source path prefixes
differ. It rejects a flipped bit at every byte including each displacement
and both one-byte extent changes. Object and linked frames agree with
the target including CIE, CFA and LSDA sites. See offline.log for details.

The default build differs in twelve bytes at +0x182 through +0x18d due
to copy order. ThinLTO force-import-all gives the desired order but
removes the panic-in-cleanup call (504 bytes). Disabling nounwind
inference across the three probe crates preserves that call. Adding
one u64 to the payload then gives 512 bytes. These are compiler controls,
not recovered original flags. The forced imports emitted 758 diagnostics
per build for unavailable external definitions. Both clean builds succeeded
and reproduced the log. Allocator symbols are intentionally unresolved
in the comparison link. The linked images are never executed.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, rustc 1.95.0
(59807616e, LLVM 22.1.2) and GNU ld 2.42, use fresh output paths.
build.sh pins the lockfile digest, offline build, overflow checks, four
jobs, optimization level 3, worker codegen units 4 and threshold 225.

```sh
set -e
p=research/work-items/RE-008-i3926-timed-push-581acb0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    out=work/timed-push-$n
    bash "$p/build.sh" "$out" >"$out.log" 2>&1
    python3 -B "$p/census.py" "$out" >"$out/result.log"
    cmp "$p/offline.log" "$out/result.log"
done
objdump -d -Mintel --start-address=0x5a7d380 --stop-address=0x5a7dcdb artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x581acb0 --stop-address=0x581aeae artifacts/node/115/hl-node
```

No gate change. Whole-component coverage, absolute data placement and
deeper callees remain open. Next test the 224-byte digest state and
resolve the scoped call before the two sends.

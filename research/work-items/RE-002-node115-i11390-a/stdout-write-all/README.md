# RE-002 #11390 • StdoutLock line writer placement

Foundation / rust-std. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ce3eb1bb863d179f02e9332a2d8864ac60fddd62. ELF VAs throughout.

## Evidence

Change types: non-ui

Test results: Two matching static runs on Python 3.12.3, pyelftools 0.33,
GNU ar 2.42 and rustc 1.95.0 x86_64-unknown-linux-gnu. Reuse the
published libstd object (MIT OR Apache-2.0) pinned through the sibling
stdio-guard-dispatch replay and the six linked-code.bin slices identified
by LINK. No new build or target execution.

    d=research/work-items/RE-002-node115-i11390-a/stdout-write-all
    python3 -B "$d/compare.py" | cmp - "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log has object and target hex, symbols, hashes,
raw and placed counts, fields (PC, offset, ELF kind, source key, address),
location records, frame and exception table.

Proof of change: The std-census window 0x5cab3b0..0x5cab555 had 373/421
equal bytes. Section 2539 now gives 421/421 after 15 signed PC-relative
placements with addend -4 and no masks. Each call binding checks a linked
callee against its target FDE body or uses a unique import. The prior replay
checks the resume PLT. Local indirect calls use unique .got RELATIVE slots.
At 0x5cab3da the newline argument precedes memrchr. The two flush_buf
calls at 0x5cab43c and 0x5cab45b share a destination. The call at
0x5cab49f reaches StdoutRaw::write_all via 0x64ec8c0, distinct from
StderrRaw via 0x64eafa0. Both cold calls use 0x64ec8b8.

## Implementation and comparison

The two 24-byte locations are unique by contents and relocated source path
(stdio.rs 860:20 and linewritershim.rs 278:41). Searching for mid > len
alone failed with 44 copies. Concatenating object rodata sections 2942,
2943, 2946 and 2947 gives one hit and places 2946 at 0x94928b.
The 52-byte FDE matches after CIE, PC and LSDA placement. Its 48-byte
LSDA matches unchanged. Every +8 destination substitution and single-bit
control at the field starts, code endpoints and sampled metadata fails.

## Results and limitations

Controller candidate node115-std-5cab3b0 for placed equality, plus FDE
0x13cda6c and LSDA 0x4000e8 for overlap review. Existing callee comparisons
are inputs. No recursive helper, CIE, runtime, whole-node or gate claim.
Next test the shared destructor and both format adapter tables against
this writer and the separate stderr path.

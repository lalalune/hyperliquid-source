# RE-008 #3926 · Quorum scratch allocation and unwind dispatch

Consensus, Linux x86-64 node #115, original ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8c6bef5f3fe9f5fd1d3588ea54fd2cecdce808c0. MIT replay including
frame checks adapted from sibling quorum-bulk-link. Existing Rust
sysroot licenses apply. Static archive analysis only.

## Reproduce

Repository root, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
GNU ar, rustc 1.95.0 (59807616e). Same Rust inputs and direct
sysroot dependencies as quorum-grow-link. No captured code runs.

```sh
export PYTHONPATH=work/elf3926
p=research/work-items/RE-008-node115-i3926-pair-a
q=$p/quorum-sort-cleanup
w=$(bash "$p/quorum-drain-archive/build.sh")
bash "$p/quorum-grow-link/build.sh" "$w"
bash "$q/build.sh" "$w"
python3 "$q/check.py" "$w" > "$w/wrap"
cmp "$w/wrap" "$q/trace.log"
"$w/tests"
```

## Evidence

Both baseline Rust tests and two trace replays passed. The replay checks
the full eight-unit drift-cycle trace including the earlier 317 versus
326 extent mismatch. With twelve base units and unchanged six-unit
quorum build, all 18 relevant objects repeat exactly. The BTreeSet
projection references driftsort_main at +0x652. The corresponding
target call at 0x22be3f5 uses cell 0x64e4df8. The preceding LEA passes
rsp+7 rather than the source's rsp+15. Keep that mismatch at 0x22be3ee.

The wrapper at 0x4f3cef0..0x4f3d036 matches 296/326 raw and 326/326
after S+A-P for eight recorded fields. No masks. trace.log preserves
both bodies, three RELATIVE cells and the unwind PLT binding. The
drift definition and all its relocations repeat from the eight-unit
archive. This build is separate from quorum-local-pivot.

At +0x1a..+0x47 the code selects the greater of ceil(n/2) and
min(n,400000). Below 205 it passes stack capacity 204. Otherwise
the checked multiply uses 20 bytes per entry. Overflow and a null
allocation use different first arguments (0 and 1) to handle_error.
The drift call passes n < 65 in r8d. Both ordinary and exceptional
heap releases pass the capacity times 20 and flags zero.

The placed CIE at 0x103d604 and 88-byte FDE at 0x131064c agree.
The 24-byte LSDA at 0x38539c agrees raw. Its middle interval
[183,197) alone has a landing pad, at +268 (0x4f3cffc). The drift
return offset is 197, so the final call byte selects cleanup. The
other seven return addresses minus one select no pad. Cleanup skips
deallocation for stack or zero capacity and resumes via 0x63f0a50.
All 438 individual body, FDE and LSDA mutations fail equality.
Changing the landing offset or action also changes decoded dispatch.

## Limits

No registration or gate. Foundation already covers the wrapper
(node115-coll-w12-4f3cef0). The original codegen flags, full caller,
allocator bodies, runtime bindings and integrated build remain open.
Next trace the projection stack slot and its preceding reserve branch.

# RE-002 #3929 · cc and the bzip2 assertion frames in node #115

Linux x86-64 ELF SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `60f37a3dbb139b1a97a439870818732b3143ad35`. Only this packet changes.

The [callback study](../RE-002-node115-dep-vendored-crates-bzip2-sys-proof/)
identified assertion IDs and transfers. This check recovers the surviving return
slots and the exact unwind state transitions on three paths from BZ2_compressBlock.
At the Rust callback's indirect panic call instruction (ELF VA 0x161dd21),
the same RSP+24 slot identifies three different callers. Offsets below are decimal
bytes relative to RSP **before** that instruction executes.

| AssertH condition | Surviving return PCs, nearest first | Slot for return into compressor's caller |
|---|---|---|
| 1003, origPtr != -1 | +24 → 0x630e4d4 | +616 |
| 1004, fallback quicksort stack bound | +24 → 0x63158f4, +3064 → 0x6317f03, +3128 → 0x630e4d4 | +3720 |
| 1005, j < 256 | +24 → 0x6317f03, +88 → 0x630e4d4 | +680 |

## Build evidence and limits

The independent vendors contain cc 1.12.0 (consensus), 1.13.0 (db) and
1.14.0 (risk spot keyed refresh). In the db vendor, bzip2-sys 0.1.13+1.0.8
declares cc "1.0" as a build dependency. Its bundled build.rs route passes
BZ_NO_STDIO with no value to Build::define. The 1.13.0 implementation stores
that pair and emits -DBZ_NO_STDIO in src/lib.rs. In bzlib_private.h this selects
the external bz_internal_error(int) assertion handler. The blocksort.c checks
and Rust C ABI are consistent with that choice. Feature and pkg-config exits
can skip this build. These files establish a candidate recipe only.

The [sort link](../RE-002-node115-bzip2-sort-error-link/) used a different
wrapper (0.1.12, panic line 74 versus 73 in the local source). Its linked
fallbackSort, BZ2_blockSort and callback and the [C link](../RE-002-node115-bzip2-c-link/)
compressor at blob offset 7904 are rechecked against the ELF over all
31,688 bytes, with independent hashes and no masks. This reuses prior compiled
evidence. Equivalent archive inputs remain possible. The target's build host,
cc version, actual build script and lock graph remain unresolved.

## Independent unwind check

Decode the four .eh_frame_hdr entries and their CIE/FDE programs directly.
Propagate stack depth from the SysV return slot through push/pop, stack
adjustments and direct branches. Compare the canonical frame address (CFA),
return rule CFA−8 and live saved register offsets at every visited instruction.
Check reverse pop order independently. The decoded rules retain offsets for
already popped registers, so only live saves are compared. The compressor
prefix ends at the blockSort call and excludes the edge to 0x630ed22.
The traversal checks 28/28 prefix instructions, 81/84 blockSort, 832/841
fallbackSort and 10/10 callback instructions. It assumes balanced returning
calls and allows syntactic fallthrough at 1004. No assertion reachability,
actual stack contents, panic propagation or full-node equivalence is claimed.

At 0x6317f27 and 0x6315ead the CFA is RSP+8 after teardown. Immediately
after the five-byte jumps the unwind rows resume RSP+64 and RSP+3040
respectively for other control flow. The ordinary 1004 call retains the
3040-byte CFA delta. The callback subtracts 24, giving CFA=RSP+32.
Changing only the final DW_CFA_def_cfa_offset operand from 8 to 16 in
each sort FDE in memory fails at its jump PC. Both checks leave code intact.

## Offline replay

Python 3 with pyelftools 0.33 and Capstone 5.0.7 tested. The isolated run
used an identical verifier copy beside temporary copies of the three prior
inputs under work/. From the integrated repository root run

```sh
p=research/work-items/RE-002-node115-local23-cc-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The log preserves raw FDEs, transfers, source and binary hashes and both
negative results. No target execution, new coverage credit or gate change.

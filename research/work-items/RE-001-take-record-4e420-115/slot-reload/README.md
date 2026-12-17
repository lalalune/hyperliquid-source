# RE-001 · Source slot reload and guarded unwind at 0x5d4e420

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The previous model passed the pointer supplied to fill to both destruction
calls. It also skipped the post-fill delete checks and the guard cleanup
on exceptional exits. The [replay](replay.py) checks the original binary's
FDEs, call-site tables, branches and dynamic symbols. The [original
excerpt](../main.txt) and earlier evidence are preserved.

## Normal return

At 0x5d4e45f the first read of source +0x650 supplies the branch and the
argument to fill. At 0x5d4e485 the routine reads out +8 again after fill,
before installing the temporary pointer. Only a nonzero old pointer leads
to delete[] at 0x5d4e4ba. That call is followed by a second read of the
temporary's pointer and another conditional delete[]. The old output
was initialized to zero before fill. The temporary's pointer was cleared
before the first deletion. For ordinary disjoint records with no intervening
writes, both deletes remain untaken. The tests exercise the conditions by
injecting writes through aliases. No concrete production alias is established.

At 0x5d4e4ce the routine reloads +0x650 into r13, clears the slot, then
tests r13. A null reload skips both destruction calls. A live reload goes
to the destructor and sized delete with 56 bytes. Both calls use r13,
even if the destructor changes the slot. The report branch skips this
reload and clear entirely.

## Exceptional exit

The CIE references `__gxx_personality_v0`. The LSDA at 0x40821a gives
exactly three call-site entries. Acquire has no landing pad. Only fill
and report have a cleanup action at 0x5d4e590. The stub saves the exception
in rbp and jumps to a separate 51-byte FDE at 0x5d4e3ea. It conditionally
calls delete[] on the current out +8, releases the guard saved in r12 and,
after the canary check, calls `_Unwind_Resume`. There is no slot clear
or temporary deletion in this fragment.

The fill wrapper at 0x61b3720 calls 0x61b35c0. Its protected range
[0x61b3670, 0x61b3707) has a cleanup at 0x61b3711 leading to the resume
call at 0x61b35b1. Report protects the array allocation at 0x61cf6c5
and resumes through 0x61cf661. These are conditional unwind edges.
Actual exception occurrence and the indirect fill targets remain open.

The model maps ordinary Python exceptions raised by fill or report to this
unwind. Cleanup hooks are assumed to return normally. Canary failure,
nested exceptions and runtime exception handling are outside the model.
The existing Python None precondition for the two arguments remains a
model constraint. The native routine has no matching argument guard.
Post-call field validation stays outside the protected call sites.

## Offline replay

Run at the repository root. The original checker uses the local #115
artifact at `work/hl-node-115.bin`. It only reads that executable as data.

```sh
p=research/work-items/RE-001-take-record-4e420-115
(cd "$p/slot-reload" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/slot-reload/replay.py"
python3 -B -m pytest -q -p no:cacheprovider tests/test_take_record_4e420_115.py
python3 -B "$p/verify.py"
```

[Offline results](offline.log) include the three reproduced regressions,
the corrected suite, table mutations and the original packet checker.

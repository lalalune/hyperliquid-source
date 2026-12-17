# RE-012 #3921 Info API indexed state users on group cache misses

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component info-api. Base 82e4cbe56503f4a4172cc44dff650ed8de64eba8. Independent Rust in src/info-api/src/position/{account,cache}.rs, unchanged dependencies and locks.

## Evidence

Change types: non-ui
Proof of change: [baseline](before.log) stopped at GroupCacheMiss for the first fixture. project_group_value now follows both the state index and a distinct selected group account index for the same user to product 2000000, balance 666666, margin 500000 and price bits 4622424694112865893.
Runtime logs: [six complete FDEs and Rust comparisons](offline.log), [focused tests](tests.log).

ELF VAs with text offsets VA minus 4096. See adjacent position-miss-flags for the 0x2422723 → 0x2c65980 → 0x2a8a600 call chain. For state +0x14e8 greater than one, 0x2a8a683 loads seeds +0x1510/+0x1518 and calls 0x2b6e540 with the 20-byte key. 0x2a8a6cd passes controls at state +0x14f0 to 0x26fe6d0. The map thus starts at +0x14d8 using the same relative fields as position-accounts.

The two 363-byte target hash bodies differ only at offsets 117–119 inside the call displacement. The two 471-byte writers differ at offset 35, comparing R11 versus R8 against four. Both hash callers zero the pending length at stack +64 before passing length 20. The branch at 0x2b4161c skips that comparison. This supports the same SipHash-1-3 calculation for this invocation only. Raw target-to-target deltas in offline.log, no masks or compiler identity credit.

0x26fe709 reads sixteen controls from the masked start, tests top-seven-bit matches in ascending order before empty, and increases the step by 16. 0x26fe747 loads the index below controls, checks count and compares key bytes +72 through +91 at stride 96. 0x2a8a6d7 rechecks the returned index and selects row +8. The Rust probe shares index logic with 0x3ee6740 while keeping distinct layout constants. Assume immutable snapshots so the second read is redundant. Invalid masks, exhausted probes, null rows and truncation use protective local stops. No native fault or panic equivalence.

Test results: 1024 cases per build including 320 numeric projections. Independent expected hashes from the pinned RE-004 reduction via position-accounts. Closed-form probe offsets 0,16,48,32 with 64 synthetic key pairs of state and account seeds. Includes replicated suffix, collision before hit, empty before candidate within a group, earlier empty group, wrong tag or key, invalid index before and after hit, default guard, and malformed storage. Deliberately inconsistent maps isolate branch order. All six range bit flips rejected.

## Reproduce

From repository root with work/ present and Python Capstone installed. Tool versions, input and source hashes in offline.log. Only independent Rust runs.

```sh
p=research/work-items/RE-012-i3921-info-api-reference-placements
bash "$p/position-miss-index/before.sh" | diff - "$p/position-miss-index/before.log"
python3 -B "$p/position-miss-index/replay.py" | diff - "$p/position-miss-index/offline.log"
bash "$p/position-accounts/tests.sh" position-miss-flags/replay position-accounts/replay position-group-cache/replay
make verify catalogue-check
```

No placement or gate requested. Cache insertion, conversion, aggregate continuation and tag-two helper remain open. Next follow 0x2a88a20 for tag two with state +0x7b9 bit zero clear.

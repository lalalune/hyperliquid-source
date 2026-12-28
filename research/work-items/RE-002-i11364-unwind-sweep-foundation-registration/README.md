# RE-001 #3906 and RE-002 #11364 | Registration retry cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is whether an unwind during the second insertion must dispose
of a newly owned name, and whether the two nested helpers reproduce all
the frame bytes. Static inspection and offline builds only.

| Inferred function | Start | Code bytes | ELF fields | FDE bytes |
| --- | --- | ---: | ---: | ---: |
| Generated name | 0x1501360 | 912 | 26 | 68 |
| Register with one retry | 0x1560ab0 | 895 | 47 | 68 |
| Debug suffix | 0x1564620 | 581 | 10 | 84 |

## What the two insertions leave live

The direct calls at 0x1560b5a and 0x1560c2d both reach 0x153a130.
Their [exception entries](cleanup.json) select different landing pads.

* The first enters 0x1560dff, attempts to release the mutex at
  0x64ffe60 and resumes. Its slow unlock at 0x1560e21 rejoins the resume.
* The second enters 0x1560dbe, releases the same mutex and reaches
  0x1560dcf. The nonzero capacity at stack offset 0x48 triggers a call
  through 0x64df4a0 with the pointer at 0x50. The slow unlock at
  0x1560df7 jumps back to the same capacity test.
* The collision diagnostic at 0x1560d92 enters 0x1560db9. This path
  jumps directly to the capacity test. The two slow unlocks themselves
  share the action-1 landing pad at 0x1560e29.

This supports the ownership in [Registration::with_fallback](../../../src/node115-base/src/registration/token.rs).
The first attempt borrows the input. The second holds an allocated
suffixed name that must survive the insertion and be released on unwind.
The diagnostic runs after unlocking. The suffix call at 0x1560b80 has
no local cleanup. Its GOT slot 0x64e11d8 resolves to 0x1564620, whose
call at 0x1564639 uses 0x64e0978 to reach 0x1501360. The Debug formatter
and generated-name allocation error each have distinct local cleanup.

## Rebuild and limits

[build.sh](build.sh) uses the [registration lock and split compilation](../RE-001-node115-foundation-registration-retry/)
with Rust 1.95.0, edition 2021, 16 codegen units, optimization level 3,
overflow checks and ThinLTO. The joint build retains the existing
[generated_name and name_suffix](../../../src/node115-base/src/registration.rs)
functions in the generator and suffix objects. Neither helper body changes.
Compiling without these APIs reproduces the same machine code but leaves
four extra zero CFI bytes per helper. Both controls stay out of the ledger.

[replay.py](replay.py) reuses the prior verifier on fresh objects, then
places the saved operands against the prior bindings. All 2,388 code bytes
match with no masks. This includes all three TPOFF32 fields with base
-0x4a8 and addends 8, 0, 0. For unwind comparisons the shared decoder
resolves CIE and LSDA references and normalizes their pointer fields.
The range, CFI including padding, CIE, personality, LSDA and type entries
match. Only three previously unassessed unwind entries receive credit.
No new code window or dependency identity is claimed. The separate
six-byte clock thunk, 264 versus 261 clock bytes and registration panic
location remain different. No probe or captured executable was run.

From the repository root with the locked crates cached, run

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-registration
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_registration_frames_115.py
```

[Offline results](offline.log) include the initial compiler failure, the
original record comparison and the controls. All proposed files are in
this packet, the focused test, the root README and generated catalogue outputs.

# RE-010 #3924: 40 timed and recording action entry wrappers (wave 3)

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static parsing
and offline rustc 1.95.0 builds only.

## Result

20 actions, each in the timed and the recording copy: 40 complete FDEs,
81,322 bytes. All 78,634 bytes outside relocation fields are equal. The 2,688
relocation bytes were each checked against a named target in verify.py.
Actions: 0, 2, 9, 10, 18, 28, 32, 36, 37, 39, 49, 59, 65, 73, 76, 77, 83, 85,
86, 87. Of the 184 timed and recording wrappers, 160 now have a window; the
24 left are actions 3, 4, 11, 24, 34, 43, 52, 53, 54, 62, 66 and 91.

## What was missing

The earlier waves stopped at these wrappers because a few conditional jumps came
out inverted (jne A; jmp B where #115 has je B; jmp A) and, in some, one store of
the error tag was duplicated. Both depend on whether LLVM lays the blocks out a
second time after merging equal tails, so the spelling of the error exits shows
in the code. These spellings give equal bytes without any LLVM option:

- account wrappers: the first admission check is a match with an early return;
  the second stays an if let.
- batch and fallible handlers: the second admission check is an if let.
- schedule_cancel and evm_user_modify: both checks are an if let.
- the three abstraction wrappers: the account test is written as different
  account first, and user_portfolio_margin computes its mode in the call.

offline.log lists the result of the same builds without the edits.

## Method and limits

- Sources are the existing central-wrapper packets (account-wrappers,
  batch-handlers, evm-handlers, fallible-handlers, user-abstraction), with the
  override lookup of wave 1 inlined and, for the recording copy, later state
  fields shifted by 0xb70 as in wave 2.
- Seven by-reference wrappers (9, 28, 49, 83, 85, 86, 87) share one compiled
  body, as do three dex-reference wrappers (10, 32, 59). Their handler targets
  differ, and each is checked against RE-010-node115-action-entry-inventory.
- Relocation targets are read from #115 and compared with the table in
  verify.py. The objects are not linked, so this is not a linked-image claim.
- liquidate (10) calls another instance of the 139-byte map drop, 0x51b1980,
  on its second unwind path. The two instances have the same code and the same
  dying_next callee. Which key type produces the second one is unknown.
- Handlers and shared callees are stand-ins here; their own windows are separate.
  The spellings are one set that reproduces the code, not proof of the original
  source text.

## Check

    cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness/Cargo.toml
    python3 research/work-items/RE-010-node115-timed-recording-wrappers-wave3/verify.py
    python3 tools/run_tests.py --only test_action_dispatch_timed_recording_wrappers_wave3_115.py

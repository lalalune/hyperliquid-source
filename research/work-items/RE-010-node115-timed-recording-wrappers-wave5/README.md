# RE-010 #3924: 10 timed and recording action entry wrappers (wave 5)

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static parsing
and offline rustc 1.95.0 builds only.

## Result

Actions 3 cancel, 4 cancel_by_cloid, 43 vault_modify, 52 multi_sig and 66
reserve_request_weight, each in the timed and the recording copy: 10 complete
FDEs, 20,312 bytes. All 19,648 bytes outside relocation fields are equal. The
664 relocation bytes were each checked against a named target in verify.py.
With waves 1 to 4, 180 of the 184 timed and recording wrappers have a window;
the 4 left are actions 11 link_staking_user and 24
validator_l1_update_reference_oracle.

## What the sources needed

- cancel and cancel_by_cloid call the separate handler that the inventory lists
  (the central packet inlined it, 363 and 412 bytes too long). The key
  selection is a block whose iterator lives inside it, so its stack slot is not
  shared with the key set.
- multi_sig passes the outer object to its key selection and calls the timed
  router directly with force 0, the inner action's index, the inner action and
  the caller (router arguments as in RE-010-node115-timed-router-second-instance).
- vault_modify and reserve_request_weight: their callees take the state without
  capturing it. Only then does LLVM merge the two tests after the override
  lookup's binary search (setae; or), which #115 shows in exactly the wrappers
  0, 24, 43 and 66. reserve_request_weight also ends with an explicit return.
- All Result-style wrappers return the handler result explicitly, as in wave 4.

sources.rs holds the new Rust; verify.py splices it in and lists every other
change. offline.log gives the build of the unchanged central sources as a
control: all five differ in length.

## Method and limits

- Sources: batch-handlers, fallible-handlers and the account wrappers of wave 1,
  with the override lookup inlined and the 0xb70 state shift for the recording
  copy as in waves 2 to 4.
- Relocation targets are read from #115 and compared with the table in
  verify.py. The objects are not linked, so this is not a linked-image claim.
- Calls to the handler must reach the handler that
  RE-010-node115-action-entry-inventory lists; the reserve callee must be called
  by that handler too. The classify GOT slot is bound as in fallible-handlers.
- The multi_sig key selection (0x4e10080, 0x4e0fd10) and the per-type key
  collectors of cancel and cancel_by_cloid have no second source here; their
  addresses come from the wrappers themselves.
- Handlers and shared callees are stand-ins; their own windows are separate.
  The spellings reproduce the code and do not prove the original source text.

## Check

    cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness/Cargo.toml
    python3 research/work-items/RE-010-node115-timed-recording-wrappers-wave5/verify.py
    python3 tools/run_tests.py --only test_action_dispatch_timed_recording_wrappers_wave5_115.py

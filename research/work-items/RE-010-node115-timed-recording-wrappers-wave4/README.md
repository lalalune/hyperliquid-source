# RE-010 #3924: 10 timed and recording action entry wrappers (wave 4)

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static parsing
and offline rustc 1.95.0 builds only.

## Result

Actions 34 token_delegate, 53, 54, 62 and 91, each in the timed and the
recording copy: 10 complete FDEs, 21,604 bytes. All 20,932 bytes outside
relocation fields are equal. The 672 relocation bytes were each checked against
a named target in verify.py. Of the 184 timed and recording wrappers, 170 now
have a window; the 14 left are actions 3, 4, 11, 24, 43, 52 and 66.

## What was missing

The wrapper macro ended with the handler result as its tail expression. Writing
it as an explicit return gives equal bytes for all five actions, with plain ?
on both admission checks and no LLVM option. verify.py applies that one change
to the central-wrapper sources. offline.log lists the same builds without it:
15 bytes differ for 53, 19 for 34, 5 for 62 and 91, and 54 is 22 bytes short.

## Method and limits

- Sources: signer-and-transfer-handlers (34, 53, 54) and fallible-handlers
  (62, 91), with the override lookup inlined and the 0xb70 state shift for the
  recording copy as in waves 2 and 3. The token_delegate route is new and is in
  delegate.rs.
- Relocation targets are read from #115 and compared with the table in
  verify.py. The objects are not linked, so this is not a linked-image claim.
- For 34, 53 and 54 the inlined handler callees must also be called by the
  separate handler FDE listed in RE-010-node115-action-entry-inventory. For 62
  and 91 the deposit callee must be the listed handler.
- The two key-selection callees of 62 and 91 (0x59d9710, 0x5434c30) have no
  second source here; their addresses come from the wrappers themselves.
- Handlers and shared callees are stand-ins; their own windows are separate.
  The spelling reproduces the code and does not prove the original source text.

## Check

    cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness/Cargo.toml
    python3 research/work-items/RE-010-node115-timed-recording-wrappers-wave4/verify.py
    python3 tools/run_tests.py --only test_action_dispatch_timed_recording_wrappers_wave4_115.py

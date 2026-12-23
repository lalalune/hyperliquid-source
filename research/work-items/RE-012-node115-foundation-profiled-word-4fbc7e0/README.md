# RE-012 node #115 profiled-mutex word snapshot 0x4fbc7e0

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Issue #3906, foundation lane. Static analysis only; no captured binary executed.

**Result:** the complete 269-byte FDE 0x4fbc7e0..0x4fbc8ed equals the build.sh model body outside its 11
four-byte relocation fields (44 bytes). There are 0 non-relocation differences; 39 bytes differ raw before
linking. The 11 fields resolve to 7 distinct destinations, which pair one-to-one with model destinations
(clock read, duration_since, parking_lot lock_slow/unlock_slow GOT slots, the sampler slot, _Unwind_Resume).
The model LSDA call-site table equals the target table, 4 call sites. One new window:
node115-fp-foundation-profiled-word-4fbc7e0.

## Observations (offline.log, records.json)

- rdi is the lock object. The body reads the clock (0x5c842e0), takes the byte lock at [rdi] (slow path
  0x64e01f8 with the None-timeout nanos 1e9), reads the clock again and calls duration_since (0x5c84210),
  loads the u64 at [rdi+0x40], unlocks (slow path 0x64e0f38), reads the clock a third time and calls
  duration_since again. The durations are unused. When the byte at [rdi+0x320] equals 1 it calls the sampler
  slot 0x64e1028 with 50, then returns the word. The landing pad unlocks and resumes unwinding.
- Direct callers: 0x4f2964a and 0x4f29dd7 in 0x4f295c0, and 0x4f29f8a and 0x4f2a717 in 0x4f29f00. All four
  are registered foundation lock scopes returning a word, so the window is foundation.

## Model

This is a copy of RE-012-node115-profiled-peers-snapshot, which uses the same workspace as
RE-012-node115-delay-schedule-snapshot. connections.rs adds Words (the guarded state: 7 words, the
returned word at T+0x38, 7 more words, so the profile flag lands at +0x320) and word_snapshot, which calls
ProfiledMutex::compute with a closure that copies the word.

One change to the shared model: Profile.sample_timing is a u8 compared with 1, not a bool. With bool, this
function compiles to test byte [rbx+0x320],1 / je; the target has cmp byte [rbx+0x320],1 / jne. That was the
only non-relocation difference (offline.log). Option<bool> == Some(true) also gives test, because 0..=2 lets
LLVM reduce the compare to bit 0. With u8, the peers compute body (0x4fbc8f0) and the delay schedule compute
body in the same build have the same instructions as with bool (offline.log); only relocated operands move,
because a function was added. So the change does not disturb the two packets that already use the model. The
flag's real type is unknown: the target only shows a byte compared with 1.

## Limits

- Inferred: the closure copies one field; the names Words, word_snapshot and the field layout around the word
  are mine. Only the word offset, the flag offset and the call pattern are observed.
- The durations are measured and dropped, as in the peers model; their use in the real code is unknown.

## Reproduce

    bash research/work-items/RE-012-node115-foundation-profiled-word-4fbc7e0/build.sh OUT
    python3 -B research/work-items/RE-012-node115-foundation-profiled-word-4fbc7e0/verify.py --model OUT/hl --check
    python3 -B research/work-items/RE-012-node115-foundation-profiled-word-4fbc7e0/verify.py --check

New code is MIT.

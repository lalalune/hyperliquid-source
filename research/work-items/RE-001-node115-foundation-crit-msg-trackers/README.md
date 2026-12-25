# RE-001 #3906: the two critical-message tracker constructors 0x1549e20 and 0x154a360 match a compiled generic

- Component: foundation (base/src/file_mod_time_tracker.rs; the caller is base/src/crit_msg.rs).
- Target: Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis and offline compilation only.
- Result: both 1,341-byte FDEs are equal to one compiled source outside the compiler relocation fields
  (2 windows, 2,682 B, 2,316 B raw-equal, 10 literal operands equal, 5 of 5 negative controls rejected). The value types,
  their readers and writers are layout stand-ins; only the constructor bodies are credited. No gate changes.

## Observations (node #115)

- The critical-message initializer 0x150c020 (registered by RE-001-node115-foundation-message-init) calls 0x154a360 for
  crit_msg_ignore (crit_msg.rs:766:13) and 0x1549e20 for bug_alert_ack (767:13).
- Both bodies take only the result pointer and the caller Location (rsi, passed on to the reader, the writer and
  unwrap_failed, so the function is track_caller).
- Each formats a path with the template at 0x43ec01: argument, argument, "/file_mod_time_tracker/", argument, ".json".
  The arguments are STATIC_CONFIG.cham_dir (GOT 0x64e0918 -> 0x64f06c0, payload +0x18, forced through Once::call when its
  state at +0x50 is not complete; Display 0x14fcb40), an empty str at 0x453aa0 (pointer 1, length 0) and a promoted
  &str at 0x63fbf70 ("bug_alert_ack", 13) or 0x63fbf80 ("crit_msg_ignore", 15).
- The rest is the FileModTimeTracker load_or_default algorithm of RE-001-node115-foundation-tracker-load-or-default with
  create = true and an empty Vec default (0, 8, 0): regular-file test, build-mode Once, write with unwrap at the caller
  Location, or clone, modification time, reader, and "could not load file, using default value. Error: {e}" (0x43dc01).
- The two bodies differ only in relocation targets: the name, the reader (0x1503670 read_typed::<string list newtype>
  for bug_alert_ack, 0x15039e0 CritMsgIgnores for crit_msg_ignore), the writer (0x1504330, 0x1504c10) and the value drop
  (0x154f600, 0x154f680).
- The node keeps the path and create flag in one stack value (path at rsp+0x80, a dead store of create = 1 at rsp+0x98)
  and reloads the path from it.

## Source

- harness/ and base/ are a copy of the RE-001 tracker-load-or-default harness (same Cargo.lock). The copy adds
  base/src/static_config.rs (a layout stand-in for global-constants STATIC_CONFIG with tracked_path::<T>()), the trait
  Tracked { const NAME } and FileModTimeTracker::<T>::tracked() in base/src/file_mod_time_tracker.rs, and in
  harness/src/main.rs the stand-in values BugAlertAcks(Vec<BugAlertAck>) and CritMsgIgnores(Vec<Ignore>) (names from
  src/node115-date-time-display/src/ack_codec.rs) and a caller in the order of 0x150c020.
- tracked() is marked inline(never): in the harness its only caller is small and would otherwise absorb it, while in the
  node 0x150c020 calls both bodies. This attribute stands in for the inlining decision of the real caller.
- Inference: the path is produced by a separate generic function (here tracked_path::<T>() in another module) that is
  inlined into tracked() only after the call-slot forwarding of the format result. That is what keeps the
  path-and-flag value in memory. Every form that builds the path inside tracked() gives 1,289 B (frame 0xb8).

## Comparison

| Form (sweep.py) | tracked() | normalized lines equal (of 276) | frame |
| --- | ---: | ---: | --- |
| packet: tracked_path::<T>() in static_config, tracked() inline(never) | 1,341 B | 276 | 0xc8 (node 0xc8) |
| inline-format: format in tracked(), TrackedPath literal | 1,289 B | 168 | 0xb8 |
| inline-format-create-first | 1,289 B | 168 | 0xb8 |
| open-layer: tracked() -> open(TrackedPath) -> load_or_default | 1,289 B | 168 | 0xb8 |
| tuple-path: open((String, bool)) | 1,289 B | 168 | 0xb8 |
| path-helper-inline-always: Self::tracked_path() inline(always) | 1,283 B | 168 | 0xa8 |
| final-no-inline-never: packet form without inline(never) | inlined into the caller | - | - |

The accepted records come from rebuild.py (the RE-012 state-encoders engine, rustc 1.95.0, ThinLTO, 16 units, offline,
locked). A second fresh build reproduces records.json and bodies.bin byte for byte. All numbers above are in offline.log.

## Unknowns

- The real names of tracked(), Tracked and tracked_path(), and where the path function lives, are not recovered.
- The value types and their readers and writers are stand-ins: the compiled writer is 297 B against 1,127 B in the node,
  and the BugAlertAcks drop is 120 B against 236 B. These callees are not credited.

## Reproduce

    python3 -B research/work-items/RE-001-node115-foundation-crit-msg-trackers/rebuild.py
    python3 -B research/work-items/RE-001-node115-foundation-crit-msg-trackers/rebuild.py --build NEW_DIR
    python3 -B research/work-items/RE-001-node115-foundation-crit-msg-trackers/sweep.py NEW_DIR
    python3 -B -m unittest tests/test_foundation_crit_msg_trackers_115.py

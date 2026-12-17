RE-001 (issue 3906) | node 115 calendar hour helper: relocation-qualified identity

Target: Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source: src/node115-base/src/calendar_hour.rs, compiled inside the ThinLTO
probe binary in probe/ (lto=thin, overflow-checks=true, codegen-units=16,
-C save-temps, rustc 1.95.0, vendored chrono 0.4.38 and anyhow 1.0.86). The
compared bytes are the post-ThinLTO node115_base object section.

Observed (offline.log, produced by replay.py on the committed tree):
- FDE 0x1567ad0..0x1567b94 (196 bytes) has no registered window before this
  packet. GOT slot 0x64e0f58 points at it and 28 call [GOT] sites use it.
- The source section is 196 bytes with 13 relocation fields (52 bytes). All
  144 non-relocation bytes are equal to the target. All 1152 single-bit
  mutations of those bytes are rejected.
- Each target relocation field resolves to the expected address, and replay.py
  asserts all 13. The cited strings are the unwrap message at 0x46787b and the
  format piece "hour out of range: " at 0x436682. Two panic Locations follow,
  at 0x63fe660 (line 57, column 44) and 0x63fe678 (line 57, column 54). The
  two vtables are 0x63fe860 (size 0, align 1, the TryFromIntError shape) and
  0x63fe8e0 (size 8, align 8, the anyhow::Error shape). The code
  destinations are GOT 0x64df6a0 (unwrap_failed in the probe, used twice) and
  GOT 0x64e0ac0 (u8 Display::fmt in the probe). 0x150d950 is the format_err
  callee. 0x63f0a50 is _Unwind_Resume. GOT 0x64df4c0 is panic_in_cleanup,
  the same slot RE-001-node115-lu-boxed-spawn names.

Negative results, all in this run and not committed as source:
- crate::time::calendar_hour, the one-line form, compares the seconds as a
  64-bit value (cmp rcx) where the target uses cmp ecx then mov edx, ecx.
  This holds with and without ThinLTO, and also for try_into, time().hour(),
  a let-bound hour and u64/usize/i32/i64 widenings.
- A non-LTO object (cargo rustc --lib --emit=obj) calls anyhow's Drop out of
  line on the unwind path; the target inlines it (mov rdi,[rsp+0x10]; call [rax]).
- A probe with only this one format_err site lets ThinLTO specialise the
  callee on the constant message, so the call takes one argument instead of
  two. probe/src/main.rs adds a second ensure! site to prevent that.

Inference: in the original, the u8 conversion was inlined late, as
calendar_hour.rs does by putting it in its own helper. The panic Locations
show that both unwraps sit on one source line (line 57, ten columns apart).
That fits the one-line form, so the exact source shape remains unknown. The
original module path base/src/time.rs is suggested by earlier packets and is
not re-derived here.

Registration: 0x1567ad0..0x1567b94 (196 bytes) is registered in
research/byte-windows/fp-foundation.json as
node115-fp-foundation-calendar-hour-1567ad0, source offset 0 into bodies.bin.
Its 13 relocation records come from windows.json. evidence_sha256 pins are
recorded for bodies.bin and windows.json. Behaviour test:
src/node115-base/tests/calendar_hour.rs. One function window; the foundation
identity gate stays open.

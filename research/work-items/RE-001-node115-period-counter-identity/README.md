RE-001 (issue 3906) | node 115 per-period counter: byte identity

Target: Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source: src/node115-base/src/bucket_guard/period_counter.rs
(PeriodCounter::record), built with rustc 1.95.0, release,
overflow-checks=true, codegen-units=1, vendored chrono 0.4.38.

Observed (offline.log, produced by replay.py on the committed tree):
- .eh_frame FDE 0x420bdc0..0x420bfab (491 bytes) is not covered by any
  registered window before this packet.
- GOT slot 0x64e5130 holds an R_X86_64_RELATIVE to 0x420bdc0; 23 call [GOT]
  sites use it, there are no direct calls, and the body occurs once.
- The rebuilt function section is 491 bytes, raw equal to the target in all
  491 bytes, with no relocations in either body. All 3928 single-bit
  mutations of the source body are rejected by the comparison.

What the bytes do (inferred from the matching source, not from names):
- self is a 24-byte value: a u64 count at +0 and a chrono NaiveDateTime at +8;
- both the stored time and the argument time are converted to zero-floored
  Unix milliseconds (two inlined copies of unix_millis) and divided by the
  period, which has no divide-by-zero check, so it is a NonZeroU64 or another
  type with a nonzero range;
- a later period sets the count to 1; an equal or earlier period adds one,
  saturating at u64::MAX; the argument time is then stored and the result is
  count <= limit.

Unknowns: the original crate, module, type and method names, and what the
23 callers count. The names here are descriptive. This packet does not
inspect the callers beyond locating them.

Registration: 0x420bdc0..0x420bfab (491 bytes) is registered in
research/byte-windows/fp-foundation.json as
node115-fp-foundation-period-counter-420bdc0, source offset 0 into bodies.bin,
with evidence_sha256 pins for bodies.bin and windows.json. Behaviour tests:
src/node115-base/tests/period_counter.rs. One function window; it does not
close the foundation identity gate.

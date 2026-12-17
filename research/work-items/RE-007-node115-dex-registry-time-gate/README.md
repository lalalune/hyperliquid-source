RE-007-node115-dex-registry-time-gate
=====================================

Component dex-registry (issue 3920). Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: three complete FDEs (3 x 594 B = 1,782 B), newly registered, are reproduced
relocation-qualified by one generic function compiled with rustc 1.95.0 (cargo release,
opt-level 3, overflow checks, 16 CGUs, ThinLTO) against the vendored chrono 0.4.38:

| FDE | Bytes | Instance | Raw-equal / reloc bytes |
| --- | ---: | --- | --- |
| 0x2bf2c70..0x2bf2ec2 | 594 | state with clearinghouses at +0x7c0 | 531 / 64 |
| 0x54cf5d0..0x54cf822 | 594 | same state, second CGU copy (same compiled body) | 535 / 64 |
| 0x54cf830..0x54cfa82 | 594 | state with clearinghouses at +0x1330 | 536 / 64 |

All non-relocation bytes are equal in all three windows (rebuild.py, offline.log).

Observations (target disassembly, offline.log)
----------------------------------------------
- pdi = asset / 10000 (mul 0x346dc5d63886594b, shr 11), bounds check against the Vec length at
  +0x7d0 / +0x1340; out of range panics with error 0x156 at l1/src/dex_registry/clearinghouses.rs:11:29
  (location 0x648b990); the 0x156 temporary is dropped through 0x44e0810 on the success path.
- Clearinghouse +0x378 (i64): the value i64::MIN (0 - x overflows, jo) skips the gate.
- Network kind byte +0xb9a / +0x170a: (kind - 1) < 2 indexes the f64 table at 0x455190 = [3600.0, 300.0].
- The f64 is passed to the helper behind GOT 0x64e0f70 (0x15ed960), which returns a Duration in rax:edx.
  Its nanoseconds are saturated to i64::MAX and split back into seconds and nanoseconds (TimeDelta::nanoseconds).
- The clearinghouse time at +0x450 (NaiveDateTime, 12 B) is advanced with chrono NaiveTime::overflowing_add_signed
  (GOT 0x64e0f78 -> 0x162a9a0) and NaiveDate::add_days (GOT 0x64e0aa0 -> 0x16290d0); on failure the code points at
  the .rodata constant 0x4679d0 = NaiveDateTime::MAX (0x7fffd6de, 86399, 999999999).
- If the result is later than the state time at +0x60 the function returns error 0x7d; otherwise it calls
  0x2bee760 (St) / its St2 twin with (state, asset) and returns Ok (niche tag 0x1a2).

Inferences (names and crate split are not proven)
-------------------------------------------------
- The deciding shape: the saturating add is a function of another crate,
  saturating_add(&NaiveDateTime, TimeDelta) -> NaiveDateTime = checked_add_signed(..).unwrap_or(MAX),
  inlined by ThinLTO, and the comparison is written saturating_add(&last, td) > st.now().
  The same trick is how RE-010-node115-exchange-three-bodies matched 0x2c59360; 194 lea sites in the binary
  address the same MAX constant, consistent with one shared helper.
- The kind enum, the 0x70-byte error enum and the state structs are layout stand-ins; only the offsets,
  constants and the error tags 0x156 / 0x7d / 0x1a2 are observed.
- The f64 helper at 0x15ed960 is modelled as an opaque never-inline function in the support crate. Its body is not
  part of this packet.

Negative results (rebuild.py --source-negatives, offline.log)
--------------------------------------------------------------
| Shape (--cfg) | Compiled length | Result |
| --- | ---: | --- |
| local_helper: same helper defined in the calling crate | 551 | DIFF (MAX folded into cmov immediates) |
| shape_now_lt: st.now() < saturating_add(..) | 611 | DIFF |
| shape_now_first: now read before the add | 611 | DIFF |

rebuild.py --self-test also rejects 6 corrupted variants of the committed records (binary digest, FDE bound,
overlap, two non-relocation bit flips, shifted relocation offset).

Reproduce
---------
    python3 rebuild.py --verify-only --self-test          # committed bodies vs target, no compiler
    python3 rebuild.py --self-test --source-negatives     # live cargo build (needs the num-traits 0.2.19 crate)
    python3 -m unittest tests/test_dex_registry_time_gate_115.py

FDE bounds are read from the target's own .eh_frame_hdr/.eh_frame (tools/elf_index.py).

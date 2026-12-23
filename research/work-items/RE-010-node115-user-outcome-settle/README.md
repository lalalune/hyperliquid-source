# RE-010 · UserOutcome settle helper (0x28fbb90, 0x57a4430, 0x57a44a0)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

- Question: which source produces the three 102-byte functions 0x28fbb90, 0x57a4430 and 0x57a44a0?
- Claim: all three complete .text FDEs (306 bytes, 285 raw-equal) equal one compiled body outside its two relocation fields
  (the GOTPCREL memcpy call and the direct call to the plan-apply function). Registry: shard research/byte-windows/fp-action-wire.json,
  ids node115-user-outcome-settle-*. None of the extents was registered on main before this packet; no copy entries were replaced.
- Status: matched outside relocations. The apply callee is a stand-in, so the three callees are recorded and not claimed.
  One compiled body is reused for the three copies; their apply callees differ (see below).

## What the body does (observed in #115)

Arguments: rdi = user, rsi = exchange state, rdx = pointer to a 224-byte Result<Option<Plan>, u8>. The first word is the tag:
3 returns status 0x25, 4 returns the byte at +8, any other tag (0, 1, 2: a plan) copies the plan to the stack
(tag, the byte at +8, then memcpy of 0xd7 bytes from +9) and returns apply(rsi, rdi, &plan).
This is the settle step described in RE-010-i3912-user-outcome-match ("use status 0x25 when there is none.
A planner error byte becomes the status"): there it is inlined into the UserOutcome executors; here it is a separate function.

| FDE | apply callee | callers (rel32 call sites) |
| --- | --- | --- |
| 0x28fbb90..0x28fbbf6 | 0x2c25160 (also called by the UserOutcome executor 0x283b5b0) | 0x2c3985c, 0x2c398a7 (function 0x2c39080) |
| 0x57a4430..0x57a4496 | 0x555bee0 (also called by the executor 0x567d220) | 0x5592f4a, 0x559311c (function 0x5592650) |
| 0x57a44a0..0x57a4506 | 0x555ad20 (also called by the executor 0x567c830) | 0x558ddba, 0x558df8c (function 0x558d4c0) |

Each apply callee is also called from one registered UserOutcome executor, so the three helpers pair with the node copy and the two
replica copies of that code. The callers 0x2c39080, 0x5592650 and 0x558d4c0 are unregistered; their owner is not decided here
(owners.tsv: exchange and dex-registry leads by inlined location). The helper is attributed to action-wire with the UserOutcome
executors whose step it is. The GOT slot 0x64df508 is R_X86_64_GLOB_DAT memcpy@GLIBC_2.14.

## Source

harness/src/lib.rs: Plan (repr(C, u64), three variants of (u8, [u8; 0xd7])) and settle follow outcome.rs of
RE-010-i3912-user-outcome-match. Two source details decide the bytes:
- settle goes through the identity passthrough p(r) = Ok(r?) of outcome.rs. A plain match on r gives the same size in another
  form (tag 4 tested before the byte load, the plan copied with one 0xe0-byte memcpy, three pushes).
- apply is crate-internal (pub(crate)), so the call is a direct PLT32 call as in #115; a pub apply is called through the GOT.

rebuild.py builds with cargo +1.95.0 build --release, opt-level 3, overflow-checks, RUSTFLAGS -C save-temps -C symbol-mangling-version=v0,
no dependencies. It searches every unregistered complete .text FDE of the compiled length: these three are the only matches.

## Reproduce

    python3 research/work-items/RE-010-node115-user-outcome-settle/rebuild.py              (replay bodies.bin against the target)
    python3 research/work-items/RE-010-node115-user-outcome-settle/rebuild.py --build DIR  (recompile into a new DIR; must reproduce)
    python3 -m unittest tests.test_user_outcome_settle_115

The replay checks whole-FDE extents, equality outside relocation fields, and two negative controls per window (one flipped byte,
a one-byte shift). offline.log holds the commands and outputs behind every number here, including the target disassembly.

## Unknowns

- The real names of Plan, apply and the callers are not known; the names follow RE-010-i3912-user-outcome-match.
- The apply callees (about 5 KB each) and the callers are not matched.

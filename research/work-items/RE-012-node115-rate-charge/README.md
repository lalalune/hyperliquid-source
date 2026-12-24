# RE-012 | RateBuckets::charge at 0x59db3a0: partial rebuild (845 of 852 bytes)

Component `transport` (net_utils rate limiter), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only. The probe is never run.

**Status: partial. No byte window is registered.** The rebuilt body has 200 of the
target 205 instructions in the same order. One saturating add differs (see below).

## Observed in the ELF (0x59db3a0..0x59db6f4, 852 bytes)

- Three callers (0x5a5de3c, 0x5a60018, 0x5a62fcf) pass the owner, a 17-byte `IpAddr`
  by reference, the amount and the limit. The key is copied to a fresh stack slot
  before each of the five calls that take it (exempt callback at +0x168, usage entry
  0x4ef76e0, two map inserts 0x4ef7fb0, set insert 0x4ef8bb0), as for a by-value
  `IpAddr` argument.
- Owner layout (repr(C), 0x200 bytes) matches the
  [rate resets](../RE-012-node115-rate-buckets/README.md): alert +0, source +0x28
  (a 0x50-byte `TrackedMultiplier` with the factor at +0x40 and the error at +0x60),
  observer +0x78 (absent when the first word is i64::MIN), usage +0x128, window +0x158,
  exempt +0x168, over-multiplier +0x170, rejected +0x1a0, alerts +0x1d0.
- The alert and multiplier crossings use plain `insert`. They do not use the
  `entry().or_insert` and `contains_key` of the corrected
  [rate_limiter.rs](../../../src/net-utils/src/rate_limiter.rs). The function returns
  one bool.
- `source.multiplier()` is inlined. When the error at +0x60 is set, it calls GOT slot
  0x64e0b18 (relocated to 0x150b310) with the empty log fields by reference, the outer
  `"{}"` template, the arguments and the Location at 0x64b0c18
  (`base/src/file_mod_time_tracker.rs`, line 62, column 13). The inner template at
  0x443c67 is `Last load of FileModTimeTracker failed: {}`.
- A first rejection with an observer calls `last_bucket_start_time` through the GOT
  (0x14c2c50). It then calls the clocked writer 0x4e3ecc0 with a result pointer,
  the observer and the `(start, key)` record by reference.

## Rebuild

[src/main.rs](src/main.rs) restates the owner struct with the same layout and the
node #115 body of `charge`. The tracker, alert config, usage row and bucket guard are
the repository types. [report/](report) holds the out-of-line logger, so the call
goes through the GOT as in #115. Build devices (not recovered code):

- `company()` adds users of the three IP tables. Without them hashbrown `entry`
  is inlined and the body is 1,712 bytes.
- `codegen-units = 4`. At 1 unit LLVM forwards the key pointer instead of copying it
  (757 bytes).
- `Store`, `Output::write` and `report::log` are boundary stand-ins.

`bash research/work-items/RE-012-node115-rate-charge/build.sh OUT` builds and runs
[compare.py](compare.py) (objdump with masked addresses). Result ([offline.log](offline.log)):

```
rebuilt 845 bytes 203 instructions; target 852 bytes 205 instructions
equal instructions after masking: 200
-cmovb r12,rbp
-mov QWORD PTR [r13-0x10],r12
+mov rax,r12
+cmovb rax,rbp
+cmovae rax,r12
+mov QWORD PTR [r13-0x10],rax
-movq xmm0,r12
+movq xmm0,rax
```

Node #115 lowers `row.amount.saturating_add(amount)` with a redundant `cmovae` into a
second register. offline.log lists seventeen source and codegen-unit trials, and
none of them reproduces it. After masking, every other instruction, the call order
and the frame size (0x78) are equal.

## Trials 2026-12-24 (negative)

[trials/micro.py](trials/micro.py) compiles fourteen stand-alone forms of the update with rustc 1.95.0
(--emit asm, opt-level 3, overflow checks). Every form that keeps the saturation gives one cmovb for
the amount and one cmove for the request count; map_or and a u128 try_from give cmovne. Range
facts on amount and limit (assert_unchecked) change nothing. No form gives the target's
mov rax,r12; cmovb rax,rbp; cmovae rax,r12.

[trials/variants.py](trials/variants.py) rebuilds this probe with one change at a time. Two new rows
beside the earlier source forms:

- RateBuckets generic over the key and instantiated for IpAddr: 845 bytes, same ten differing lines.
- charge internal with three direct callers that pass the target's arguments ((end - start + 1, 10000),
  (1, 1000), (1, 1)): 820 bytes. Interprocedural constants shorten the limit conversion to f64, which the
  node keeps in full, so the node's callers did not propagate these constants into charge.

Raw output: [trials/offline.log](trials/offline.log). The double cmov is still unexplained.

## Unknowns and next step

- The source form or build setting behind the double cmov. The next things to try
  are the codegen-unit split of the real instantiating crate (cgusim) and whether
  `Usage::amount` is updated through a helper with its own control flow.
- Whether the logger at 0x150b310 is `report_with` itself or a free function it calls.
  Only its argument shape is observed.

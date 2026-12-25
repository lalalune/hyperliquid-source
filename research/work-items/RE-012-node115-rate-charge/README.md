# RE-012 | RateBuckets::charge at 0x59db3a0: compiled rebuild equal outside relocation fields (852 bytes)

Component `transport` (net_utils rate limiter), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only. The probe is never run.

**Status: one window registered (2026-12-24),** `node115-fp-transport-rate-charge-59db3a0`
in research/byte-windows/fp-transport.json. The compiled body has the same 852 bytes: all
796 bytes outside the 14 relocation fields are equal, 805 bytes are raw-equal, and the
.eh_frame CFI is equal (neither side has an LSDA). Every field binds to a callee or datum of
the same role (table below). Until 2026-12-23 the packet stopped at 845 bytes; the history is
kept below. Component code and data identity stay open; no gate is requested.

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

The amount update is the one place where the source shape was found by comparing
lowerings (see "Amount update" below):

```rust
let (sum, overflow) = row.amount.overflowing_add(amount);
let saturated = row.amount.saturating_add(amount);
row.amount = if overflow { saturated } else { sum };
```

`if sum < row.amount { row.amount.saturating_add(amount) } else { sum }` gives the same
205 instructions (trial y6 in [offline.log](offline.log)). Only the IR shape is proved, not
which spelling the node source used.

## Reproduce and compare

```sh
p=research/work-items/RE-012-node115-rate-charge
bash $p/build.sh OUT_A && bash $p/build.sh OUT_B
python3 $p/rebuild.py OUT_A OUT_B
python3 $p/rebuild.py
```

build.sh links with --emit-relocs. With two build directories, [rebuild.py](rebuild.py)
compares both links and rejects any drift between them; without arguments it replays
records.json and rebuilt.bin. It requires the same extent, CFI and no LSDA, equality outside
the relocation fields, a binding for every field and one compiled target per node target,
and it rejects every single-bit change and the short, long and shifted copies of the node
body. Bindings:

| node referent | role | probe |
| --- | --- | --- |
| 0x4ef76e0 | hashbrown `rustc_entry` (usage) | hashbrown `rustc_entry` |
| 0x4ef7fb0 (x2) | `HashMap<IpAddr, u64>::insert` (alerts, over-multiplier) | hashbrown `insert` |
| 0x4ef8bb0 | `HashSet<IpAddr>::insert` (rejected) | hashbrown `insert` |
| 0x14c2c50 (GOT) | `BucketGuard::last_bucket_start_time` | node115-base |
| 0x582a220 | `LimitedDisplay` Display | node115-base |
| 0x4e395b0 | `<&T as Display>::fmt` | core |
| 0x150b310 (GOT) | logger | stand-in `report::log` |
| 0x4e3ecc0 | observer write | stand-in `Output::write` |
| 0x451210, 0x450170 | u64 to f64 conversion constants | equal bytes |
| 0x443c67, 0x43b857 | templates `Last load of FileModTimeTracker failed: {}`, `{}` | equal bytes |
| 0x64b0c18 | `Location` for the logger | differs (below) |

The `Location` record differs and is outside the window: the node one names a 33-byte path,
line 62, column 13 (`base/src/file_mod_time_tracker.rs`), the probe one names
`src/net-utils/src/rate_config.rs` line 168, column 24. So the node attributes the report
call to the base crate tracker code, which the probe `TrackedMultiplier::multiplier`
does not reproduce.

## Amount update

[trials/ir.py](trials/ir.py) takes the IR rustc emits for the earlier probe (one
`saturating_add`) and lowers it with the toolchain llc (LLVM 22.1.2). As emitted,
`llvm.uadd.sat` gives one `cmovb`. Replacing it by `select(overflow, uadd.sat(a, b), a + b)`,
or by the equivalent select pair, gives the node sequence `mov rax,r12; cmovb rax,rbp;
cmovae rax,r12`; with that one change the whole function lowers to the node 205
instructions. InstCombine does not fold such a select, because it cannot see that the
saturated value equals the sum when there is no overflow. The Rust form above produces
it directly.

## History: the 845-byte rebuild (2026-12-19)

The earlier source used a plain `saturating_add`. Its result
([offline.log](offline.log), first part):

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

## Trials 2026-12-24 with the plain saturating_add (negative)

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

- The node spelling of the amount update (only its IR shape is proved).
- Why the node logger Location points into base/src/file_mod_time_tracker.rs.
- Whether the logger at 0x150b310 is `report_with` itself or a free function it calls.
  Only its argument shape is observed.

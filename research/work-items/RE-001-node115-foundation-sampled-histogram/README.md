# RE-001 #3906: the sampled latency histogram wrapper 0x15494d0 matches compiled source

- Component: foundation (base crate; the histogram it wraps is the base latency observer 0x1547530). Its only caller is
  the info request handler 0x2e3ed10 (window in research/byte-windows/fp-info-api.json).
- Target: Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis and offline compilation only.
- Result: the 306-byte FDE 0x15494d0..0x1549602 is equal to the compiled `SampledHistogram::observe` outside the
  compiler relocation fields (1 window, 306 B, 274 B raw-equal, 5 of 5 negative controls rejected). The 32 differing
  bytes are the rel32 fields of the 8 call and jump sites. The histogram and the sampler are layout stand-ins and are
  not credited. No gate changes.

## Observations (node #115, offline.log)

- Reached only through GOT slot 0x64e1030, from one call site, 0x2e3fd4b (callers.py).
- Arguments: rdi = self, xmm0 = value. self is a parking_lot `Mutex` (lock byte at +0, data at +8, 0x260 bytes) followed
  by a stride at +0x268 that is read before the lock is taken and stored with a plain `mov` (a relaxed atomic).
- Divisor: 1 when the stride is below 2000 (`cmp r15,0x7d0; jb`), otherwise stride / 2000 (multiply by
  0x20c49ba5e353f7d after `shr 4`). It goes to the one-in-N sampler 0x1562120 (GOT 0x64e1028); on false the function
  returns before locking.
- Lock fast path `lock cmpxchg byte [rbx], 1`, slow path 0x5bb59d0 with a timeout of None (edx = 1000000000, the
  Instant niche). Unlock fast path `lock cmpxchg` back to 0, slow path parking_lot unlock_slow 0x5bb5650 (fair = false).
- The histogram observe 0x1547530 (GOT 0x64e1010) gets (&data, value, divisor). Afterwards the function takes the
  Option<(usize, usize)> at data+0x10 (tag at +0x18 of self cleared to 0).
- If it was Some((next, count)): when count > 20000, or stride > 2000 and count < 200, the guard is released first and
  then next is stored at +0x268; otherwise next is stored while the lock is held and the guard is released after.
  Both conditions are computed as flags (setae / setb, `and cl, dl`) and the count > 20000 test branches first.
- The unwind pad unlocks the mutex and resumes; panic_in_cleanup guards the pad.

## Source

- base/src/sampled.rs: `SampledHistogram { hist: parking_lot::Mutex<Histogram>, every: AtomicUsize }` and
  `observe(&self, value: f64)`. The names are ours; no string in the function names them.
- base/src/histogram.rs and base/src/sampler.rs are layout stand-ins (size 0x260 with the report slot at +0x10;
  `one_in(NonZeroUsize) -> bool`, after the RE-012 timed-attempt-placement reading of 0x1562120). Keeping them pub in other
  modules of the same crate with 16 codegen units makes the calls GOT-indirect as in the node.
- parking_lot 0.12.3 and its dependencies come from src/net-utils/vendor (path patches in harness/Cargo.toml).
- Built by rebuild.py with the RE-012 state-encoders engine (rustc 1.95.0, ThinLTO, 16 units, offline, locked).
  A second fresh build reproduces records.json and bodies.bin (offline.log).

## Comparison (sweep.py, offline.log)

| Variant of the condition or the divisor | size | normalized instructions equal (of 83) |
| --- | ---: | ---: |
| packet: `(count > 20000) \| (every > 2000 && count < 200)`, `NonZeroUsize::new(every / 2000).unwrap_or(MIN)` | 306 B | 83 |
| if-else-stride: divisor `if every < 2000 { 1 } else { every / 2000 }` | 306 B | 83 |
| max-stride: divisor `(every / 2000).max(1)` | 299 B | 80 |
| negated-and: `!(count <= 20000 && (every <= 2000 \|\| count >= 200))` | 306 B | 79 |
| few-first-or: `(every > 2000 && count < 200) \|\| count > 20000` | 306 B | 75 |
| short-circuit-or: `count > 20000 \|\| (every > 2000 && count < 200)` | 300 B | 66 |
| store-in-both-arms: short-circuit test, store in both arms | 300 B | 66 |

## Inferences

- The node evaluates both halves of the test without short-circuit branches, which the non-short-circuit `|` reproduces;
  the two divisor spellings that give 83 of 83 are equivalent and the packet does not decide between them.
- The early release of the guard in the out-of-range case suggests the original does more work there (a log call, for
  example) that is not in this function; nothing else of it is visible in the bytes.

## Unknowns

- The real type and field names, and what the out-of-range branch was meant to do besides releasing the lock.
- The stand-in callees differ in size from the node: one_in 20 B vs 469 B, Histogram::observe 139 B vs 5,747 B, and the
  vendored lock_slow 1,709 B vs 1,693 B. They are not credited.

## Reproduce

    python3 -B research/work-items/RE-001-node115-foundation-sampled-histogram/rebuild.py
    python3 -B research/work-items/RE-001-node115-foundation-sampled-histogram/rebuild.py --build NEW_DIR
    python3 -B research/work-items/RE-001-node115-foundation-sampled-histogram/sweep.py NEW_DIR
    python3 -B -m unittest tests/test_foundation_sampled_histogram_115.py

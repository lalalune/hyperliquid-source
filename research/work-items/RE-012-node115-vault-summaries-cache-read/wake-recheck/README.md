# RE-012 #3921 | When does a vault read skip the bucket wake?

Info API, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source/reference 735bd30d00426b900b701981886ee251c72dcdd0.
This packet and src/node115-info-vault-summaries-select/l/examples/wake_release.rs
extend the stable wake-contended cases with an independent Rust decision
model. Previously every slow release fixture woke a bucket waiter.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, GNU readelf
2.42 and rustc 1.95.0 (59807616e) run

```bash
p=research/work-items/RE-012-node115-vault-summaries-cache-read/wake-recheck
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Standalone std-only Rust, edition 2021, overflow checks on, opt levels
0 and 3. No dependency changes. Only reconstructed Rust executes natively.

## Evidence

- Change types: non-ui
- Runtime logs: offline.log includes FDE hashes, relative slots, syscall
  import, call-site tuples (hit, held, replacement, stage) and matched
  (remaining word, slow entry, bucket wake, vault wake). Two traces show
  ELF VA, bytes, successor and post-instruction bucket word.
- Proof of change: start at 0x5bb2358 for a selected vault waiter or
  0x5bb23a7 for a miss, using the stack return and live R14/R15 roles
  checked in wake-contended. After the byte-checked XADD decrement,
  both test the old word. Below four or with bit one set they bypass
  0x64ec150. Otherwise [0x5bb66b0,0x5bb678b) reads the current word.
  A replacement before this load or immediately before 0x5bb66df
  gives the same result for each pair. The latter fails CAS and branches
  back at 0x5bb66e4. A queue with bit one set returns at 0x5bb6760.
  With only bit zero set on the pointer the helper claims bit one,
  caches the tail, then retries at 0x5bb6757 and clears bit one without
  touching the waiter flag. This suggests a new holder now owns release.
  The hit still returns to 0x5bb23f4 and requests the vault wake at
  0x5bb239c. A miss returns directly to 0x2a4ab1e.
- Test results: 36/36 per build, four stable words and seven replacements
  at each of two stages for each caller. Five corruptions rejected across
  the two caller masks, helper recheck, owner test and tag clear.

Single synthetic replacement only. Small tagged words exercise numeric
boundaries without asserting scheduler reachability. The interpreter
supplies zero for syscall returns and checks stack balance and wake order.
No live concurrency, full response replay for races, new dependency
identity, compiled masks, window registration or gate claim. Next trace
a new queue head published during the singleton removal retry at 0x5bb6735.

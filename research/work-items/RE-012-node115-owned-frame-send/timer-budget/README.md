# RE-012 #3911 | Can a stalled chunk poll its timer with zero units?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 252973db06c4493c995c67be1e587ce6dc6f6865. Independent Rust in
src/node115-owned-frame-send/lib.rs and tests/budget.rs. Unchanged lock.

## Reproduce

Repository root, Rust 1.95.0, Python 3 with Capstone, GNU readelf.
Only offline synthetic writers and static ELF analysis. Versions, current
source and input hashes in tests.log and static.log.

```sh
p=research/work-items/RE-012-node115-owned-frame-send/timer-budget
bash "$p/run.sh" >/tmp/tbud 2>&1
sed -e "s|$PWD|<repo>|g" -e 's/ *$//' /tmp/tbud >"$p/tests.log"
python3 -B "$p/check_budget.py" >"$p/static.log"
make verify catalogue-check
```

## Evidence

static.log contains six FDE hashes, ELF VA bytes (text VA minus 4096)
and relative slots. For stable live TLS, 0x5ab66e8 forms the low bit
(!limited | units!=0). The short-write backedge at 0x5ab6837 skips
resampling. Only pending passes this bit to 0x5ce94c0. As observed for
a different caller in RE-012-poll-tls-gate-115, the wrapper clears the
limit only for a true bit and current limited zero. It restores word 1
on return or through 0x5cf3190 on unwind.

At 0x5cf2d99 an unguarded exhausted poll requests wake through 0x5cf3b90
and returns 1 without touching the entry. Otherwise limited admission
decrements the high byte. After registration and waker handling the
non-sentinel at timer +0x38 returns pending and refunds. All ones with
zero status at +0x58 returns ready and spends the unit. The cleanup
0x5cf2fdc calls 0x5cf1d10 with saved tag/count. Rust uses scoped guards.

## Results and limitations

Base lacked cooperative polling (before.log from cargo test --test budget
with new fixture). Now 16 tests per profile, strict Clippy and prior
allocator traces pass. 80/80 debug/release rows match branch projection
for initial/current budget, expiry, registration-visible budget, final
budget, wakes and timeout. -1 denotes unlimited, -2 skipped registration.
Eight inverted branches reduce agreement. Both unwind guards tested.
make verify passed on base. catalogue-check reports stale shared README.md.

Current budget transitions are injected by the writer. No native TLS
initialization/destruction, waker queue execution, ABI or codegen claim.
No masks, window or gate requested. Next connect write readiness debits
at 0x5cf22f0 to the same cell.

# RE-010 #3925 vaults — child conversion stops before the weight snapshot

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 7e05474389aaeb867f52ba2a6fccee1cc4b642e3. Partial semantic comparison.

## Evidence

Change types: non-ui

Proof of change: Previously the child callback returned i64 unconditionally.
WeightChange::prepare_indexed in src/node115-vault-weight-update/lib.rs
now propagates the first conversion stop and preserves diagnostics in
order across total, owner, child and per-key arithmetic. The existing
infallible entry shares the loop. Only success yields a writeback token.

Runtime logs: offline.log records the ELF VA caller at 0x44aee4c, the
complete 0x44ad9e0..0x44ae31f FDE and amount/conversion FDEs. The calls
at 0x44ada53 and 0x44adc67 enter 0x44a9430. The latter must return before
ADD at 0x44adc6f and JO at 0x44adc72. CMOVO at 0x44adcc4 saturates the
running amount. R12 is replaced at 0x44adcec before snapshot.

The replay composes the parameter-amount instruction evaluator's 512
outcomes with the amount-prepass OF model and the redistribution Fraction
oracle. Each four-key fixture shares parameter and factor rows and uses
two seeded address tables. Single-key outcomes are reused by value, with
address selection separately exercised in Rust. This is a composition
of static projections, not an instruction trace through a native tree.
W marks total overflow, C child overflow, digits identify the key for
S/U/R/H/T events defined in parameter-amount. Compare stop, event order,
three lazy cells, old and inserted weight bits. On failure the probe
leaves the map untouched. Partial bounds payloads are covered separately
by base-rows.

Test results: 4608/4608 equal at each optimization level, 1157 returns
and 3451 stops. Wrapping child sums, swallowing child errors, narrowing
mode and skipping owner changed 725, 1382, 169 and 3652 outputs respectively.
tests.log retains toolchain, source hashes, Cargo results and parent checks.

## Reproduce

From repository root, default linker, unchanged lockfile and no new dependencies.

```sh
p=research/work-items/RE-001-node115-vault-weight-update
s=src/node115-vault-weight-update
PYTHONPATH=tools python3 -B $p/child-parameters/replay.py | sed 's/ *$//' | diff - $p/child-parameters/offline.log
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo test --offline --locked --release --manifest-path $s/Cargo.toml
python3 -B $p/verify.py
sha256sum -c $p/child-parameters/MANIFEST.sha256
```

Only independent Rust executed. Assumes valid logical maps and returning
diagnostics. No native layout, synchronization, unwind, byte identity,
placement, masks or gate claimed. Next join the caller's record writes
after 0x44aee51 to the successful weight update.

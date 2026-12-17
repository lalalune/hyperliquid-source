# RE-010 #3925 vaults — arithmetic calls in split settlement

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e33a436864fd130cb804c1f5247d37fadbecda7a. MIT.

## Evidence

Change types: non-ui

Proof of change: src/vaults/src/split.rs now emits the arithmetic
diagnostics around the three counter checks. SplitBase forwards them
and execute_split_with_ledger accepts caller-provided equity and
reweight effects. The original convenience entry retains silent
diagnostics. before.log uses that surface on the base. Its empty event
trace differs on 699/1024 cases. This includes counter events already
available via the packed path. No claim of 699 wrong balances.

Runtime logs: target.log selects raw ELF VA instructions from objdump
-d -Mintel --start-address=0x44af2f0 --stop-address=0x44b04b6. The split
computes the gap twice. After a positive overflowing difference and the
tiny guard, 44b01c2 reports again. At 44b01e9 the addition uses the
wrapped difference. The normal counterpart is 44af91d. Their overflow
edges join at 44b01f7. The borrow at 44afe06 reports before storing zero
to the rewritten basis. Net and both closing gap subtractions have
separate handlers. Names are inferred. after.log lists all 15 call VAs,
location pointers decoded from LEA, visit counts and sample vectors.
The static harness verifies each observed location argument. No runtime.

Test results: 1024/1024 per profile with seed 3925. Compare ordered
diagnostics, status, counter, basis, net and the five f64 receipt words
at +8 through +0x2f on 519 successes. 505 early returns. No masks on
these fields. Inverting JNO and JAE in detached instructions changed
85 and 519 call traces respectively. Remainder and depositor counter
overflow have zero hits. The second subtraction total minus saturated
(total minus cut) remains representable for signed inputs because the
result lies between zero and cut. See ../split-ledger for depositor
counter overflow under synthetic helper writes. ../split-base/probe.rs
now rejects unexpected arithmetic events explicitly. Replayed before
refreshing that probe's manifest entry. Prior logs unchanged.

## Reproduce

Repo root, locked local dependencies, default linker. tests.log includes
tool versions and source hashes. The baseline flag selects the old API.

~~~bash
d=research/work-items/RE-001-node115-vault-weight-update
q=$d/split-arithmetic
a=(--offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/vault)
for opt in '' --release; do cargo build "${a[@]}" $opt; cargo test "${a[@]}" $opt; done
export PYTHONPATH=tools
python3 -B "$q/replay.py" baseline | diff "$q/before.log" -
for name in split-arithmetic split-base split-ledger split-stops; do
    python3 -B "$d/$name/replay.py" | diff "$d/$name/after.log" -
done
sha256sum -c "$q/MANIFEST.sha256"
~~~

Synthetic owner and child amounts, balance responses and basis rewrite.
Target movement helpers are hooked here. See ../split-base for row
effects. Diagnostic internals, lazy initialization, complete result ABI
and compiled identity remain open. No registration or gate. Next trace
the lazy branches around the ratio checks and their shared static.

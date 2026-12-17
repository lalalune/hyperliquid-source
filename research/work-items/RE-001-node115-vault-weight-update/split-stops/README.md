# RE-010 #3925 vaults — packed split stops across the debit

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 01cb3b58f01b8470d170035377fb4663a18b0d4f. MIT.

## Evidence

Change types: non-ui

Proof of change: before.log lists the missing API when compiling probe.rs
against the base. The old i64 lookup could only return normally.
src/vaults/src/split.rs now carries the address, phase and BaseStop
(including bounds partials) through execute_packed_split. Both returning
interfaces use the same fallible core. Only a completed weight preparation
rewrites the occupied rows.

Runtime logs: target.log selects ELF VAs from GNU objdump -d -Mintel
of the pinned image. The initial calls at 44af36e/44af596 precede
the debit via slot 64e7170 and ledger+4a8 store. The call at 44afcdd
enters 44ad9e0 where JLE at 44ada29 skips both amount calls unless
the delta is positive. A stop there precedes relookup and basis/net stores.
after.log includes exact FDE ranges, packed projection results and sample
rows. See adjacent split-writeback for the returning join and allocator
hooks reused here. The evaluator follows split into reweight on one stack.
The 44a9430 hook supplies separately evaluated #115 shared-memory
conversion outcomes for one selected address and zero for absent keys.
Inputs are signed start, ring/tree, selected key (0 owner, 1/5 children),
initial and later faults (0 normal, 1 bounds, 2 invalid, 3 divisor),
mode and second balance. Addresses preserve equality and order.

Test results: 504/504 per profile compare phase, key, cause, partial
words, counter and both rows (ratio bits, basis and net), no masks.
144 initial stops have no debit. All 48 later stops follow a zero
debit with no credit or row change. 64 balance errors and 248 settlements
cover bypasses. JLE to JG changes 96 cases and NEG to NOT changes 64.
tests.log records versions, historical input hashes and 22 tests per build.

## Reproduce

From repo root with existing lock, default linker and Python Capstone.
Compile the same probe on the base for before.log (error headings only).

~~~bash
p=research/work-items/RE-001-node115-vault-weight-update/split-stops
a=(--offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/vault)
for opt in '' --release; do cargo build "${a[@]}" $opt; cargo test "${a[@]}" $opt; done
rustc --edition=2021 $p/probe.rs --extern vaults=work/vault/debug/libvaults.rlib -L dependency=work/vault/debug/deps -o work/vault/p
PYTHONPATH=tools python3 -B $p/replay.py | diff $p/after.log -
PYTHONPATH=tools python3 -B $p/../split-writeback/replay.py | diff $p/../split-writeback/after.log -
~~~

Static synthetic snapshots only. Fault injection changes the view across
the external debit, with no claim of runtime reachability. Ledger internals,
diagnostic sites outside amount/weight, unwind, rollback, helper identity,
compiled bytes and full receipts remain open. No registration or gate.
Next compare ordered balance, debit and credit calls including zero amounts.

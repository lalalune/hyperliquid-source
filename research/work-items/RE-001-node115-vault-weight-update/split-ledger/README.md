# RE-010 #3925 vaults — split ledger calls and signed counter reloads

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base aede244b0c308cd7460ba5eb2a4daa1f45d03f43. MIT.

## Evidence

Change types: non-ui

Proof of change: before.log shows the missing ledger interface on the
base. Fixed balances and local arithmetic alone lost calls on failed
splits and could not represent helper writes to the signed counter.
src/vaults/src/split.rs now connects packed conversion and occupied weight
writeback to SplitLedger through settle_packed_split. The existing
entry points use fixed responses. The probe supplies -1 for both unused
request balances to detect accidental reads.

Runtime logs: target.log selects ELF VAs from GNU objdump -d -Mintel
--start-address=0x44af2f0 --stop-address=0x44b04b6. Balance calls use
slot 64e5078 at 44af82b and 44afb76. Debit via 64e7170 precedes
the read at 44afbc3 and subtraction. After reweighting and the basis
store, optional leader and unconditional depositor credits call
4472ea0. Each reloads ledger+4a8 before signed addition. CMOVG selects
the nonnegative payment, while 44aff99 subtracts the signed remainder.
The three returning overflow diagnostics are identified by call VA.

Test results: after.log records FDEs, raw examples and output hashes.
432/432 comparisons per profile check ordered balance responses, movement
kind, key and amount, pre-call counter, overflow site, stop partials,
final counter and both rows, with no masks. 144 initial stops, 96 balance
errors, 48 post-debit stops and 144 settlements. 24 leader credits and
144 depositor credits. Debit, leader and depositor overflows occur on
32, 8 and 28 cases respectively. Reversing each arithmetic operation
changes 96, 24 and 84 results. tests.log includes toolchain, input
hashes and 22 passing tests per profile.

## Reproduce

Repo root, existing lock, default linker. Compile probe.rs against the
base for before.log (error headings). Use the same commands after editing.

~~~bash
p=research/work-items/RE-001-node115-vault-weight-update/split-ledger
a=(--offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/vault)
for opt in '' --release; do cargo build "${a[@]}" $opt; cargo test "${a[@]}" $opt; done
rustc --edition=2021 $p/probe.rs --extern vaults=work/vault/debug/libvaults.rlib -L dependency=work/vault/debug/deps -o work/vault/p
for x in "$p" "$p/../split-stops" "$p/../split-writeback"; do PYTHONPATH=tools python3 -B "$x/replay.py" | diff "$x/after.log" -; done
~~~

Static synthetic inputs from ../split-stops with two added fields for
helper mode and commission bits. Mode 0 preserves the word, 1 triples
and adds 17, 2 supplies MIN for debit and MAX for credit. B/D/C denote
balance, debit and credit, @ gives the counter on entry. With mode 1
even zero debit and zero credit produce 9000000068 from 1000000000.
These writes test the caller contract. Actual helper effects, data
ownership, non-counter split diagnostics, unwind, receipt encoding and
compiled identity remain open. No registration or gate. Next trace
4472ea0 for a concrete credit path and determine which writes it makes.

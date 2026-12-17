# RE-010 #3925 vaults — split debit through weight update and relookup

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 79648d86f335981a5ee2f938c6cb4c01078eadef. MIT.

## Evidence

Change types: non-ui

Proof of change: before.log records the missing API and the first numeric
sample with the joined draft's original full-width mode check. The upper
four bytes at state+4 are 0x45423f3c, initialized by the split harness.
The old branch skipped children with mode 2, producing -446250 in the net
slot instead of -896250. Both 0x44af376 and 0x44ada58 compare a dword.
Mode 258 skips the same children. src/vaults/src/split.rs now uses the
low dword and offers execute_reweighted_split with the same amount source
for both walks. The callback API remains available. The first lookup
establishes occupancy and the nested update rewrites all share fractions.
The projection uses dummy tails and seed because neither affects ratios.

Runtime logs: target.log records ELF VA bytes. replay.py removes the
0x44ad9e0 hook from vault_split_body115 and follows the actual direct
call at 0x44afcdd with one stack and heap. FDE 0x44af2f0..0x44b04b6
passes the copied depositor key, negated delta and original total.
For all 542 successes the nested function returned at 0x44ae2a4,
0x44afdae called the ring lookup and the caller wrote basis at +8
(0x44afe28) and net at +16 (0x44affa7). Two-row rings wrap at capacity
two and exercise 0x436e0a0. See ../packed-writeback for inner bytes.

Test results: after.log records 960/960 per profile, including 366 none
and 52 balance errors. Inputs are owner amount, ratio and share bits,
two balances, row count and first state word. Outputs compare status,
ordered amount keys (0 owner, 1 and 5 children), counter and every
row's share bits, basis and net. 120 positive changes repeat lookups.
No masks. Changing NEG to NOT at 0x44afc84 altered 314 cases. Redirecting
the basis store to +16 altered 542. tests.log gives 22 passing tests per
profile including sample 50, versions and hashes (checkout prefix removed).
catalogue.log records the unrelated stale shared README on the working base.

## Reproduce

Repo root, existing lock and default linker. For before.log compile the
probe on the base and then compare the first sample with the initial
split tag comparison restored to req.vault_tag == 2.

~~~bash
p=research/work-items/RE-001-node115-vault-weight-update/split-writeback
a=(--offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/vault)
for opt in '' --release; do cargo build "${a[@]}" $opt; cargo test "${a[@]}" $opt; done
rustc --edition=2021 $p/probe.rs --extern vaults=work/vault/debug/libvaults.rlib -L dependency=work/vault/debug/deps -o work/vault/p
PYTHONPATH=tools python3 -B $p/replay.py | diff $p/after.log -
PYTHONPATH=tools python3 -B $p/../packed-writeback/replay.py | diff $p/../packed-writeback/after.log -
for r in '44af373 44af384' '44ada58 44ada5c' '44afc65 44afcec' '44afda6 44afe2d' '44aff91 44affac'; do set -- $r; objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node; done
~~~

Static synthetic cases only. Key labels preserve order and equality.
Returning amount callbacks, balances, ledger services, lazy initialization,
diagnostics, comparison and successful allocation/resize are harness
boundaries. No full receipt, tree maps, unwind, compiled identity,
placement or gate claims. Next trace a failed packed lookup on the second
walk and determine what remains observable after the debit.

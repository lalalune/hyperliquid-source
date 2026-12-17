# RE-010 #3925 vaults — split base rows across partial settlement

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ac063e196bacd11cdf653d713d8370b97f2b0a59. MIT.

## Evidence

Change types: non-ui

Proof of change: before.log records the missing concrete connection.
src/vaults/src/split.rs now routes the admitted movements from
settle_packed_split through BaseLedger::apply and reports row overflow
independently of aggregate overflow. Even a zero debit creates membership
before an after-debit stop. The leader's saturation does not truncate
the movement passed to the counter.

Runtime logs: target.log selects GNU objdump ELF VAs from the split FDE
and Capstone instructions from ../base-movements/offline.log. The debit
via 64e7170 and credits to 4472ea0 use signed SUB and ADD at row+48 hex.
after.log records FDEs, raw examples and output hashes. Detached static
evaluation joins ../split-stops at movement calls to ../base-movements
by key and amount, carrying logical rows across calls. Each helper uses
isolated synthetic storage with an empty membership tree. Hash, set,
vacant insertion, allocator, diagnostics and availability remain hooks.
No captured execution. Distinct keys only. Mode 0 has vacant recipients,
1 seeds MAX-1, 2 additionally seeds aggregate MAX. The packed fixtures
include deliberate post-debit faults. A positive weight delta here
follows zero spend. No changed nonzero balance reread is established.

Test results: 432 comparisons per profile of status, stop details,
counter, both share rows, three base starts and memberships, ordered
overflows. 144 settlements, 144 initial stops, 96 balance errors and
48 later stops. Controls suppress each membership separately. No masks.
tests.log includes tools, inputs and 27 tests per profile.

## Reproduce

Repo root, existing lock and default linker. For before.log compile
probe.rs against the base debug rlib and retain error headings.

~~~bash
q=research/work-items/RE-001-node115-vault-weight-update/split-base
a=(--offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/vault)
for opt in '' --release; do cargo build "${a[@]}" $opt; cargo test "${a[@]}" $opt; done
PYTHONPATH=tools python3 -B "$q/replay.py" | diff "$q/after.log" -
sha256sum -c "$q/MANIFEST.sha256"
~~~

Availability, index layout, shared packed view construction and emitted
byte identity remain open. No gate or registration. Next check split
diagnostics after credit against the signed net and gap stores.

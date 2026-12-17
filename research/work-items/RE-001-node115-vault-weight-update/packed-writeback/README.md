# RE-010 #3925 vaults — packed weight update through return

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 46436264664c961a57c5ec65ddc2088129bdece7. MIT.

## Evidence

Change types: non-ui

Proof of change: before.log shows the missing caller API. PackedWeightUpdate
in src/vaults/src/amount.rs now sequences the fallible amount calls and
WeightChange::write_back, separating owner and target. The child conversion
can terminate the operation before any map writes. Prior diagnostics and
defaults are covered separately by ../packed-prepass.

Runtime logs: target.log gives original ELF VA bytes. Split calls at
0x44afcdd. FDE 0x44ad9e0..0x44ae31f saves RSI (target) and R8 (seed).
After the prepass, the collector at 0x3bcc440 uses 0x3dda220 to scale
72-byte records into 32-byte rows. Calls at 0x44ade30/3a select the
temporary entry before adding delta / 1e6. The original map entry calls
at 0x44ae056/097 surround construction of the 48-byte default. The final
store at 0x44ae0a2 changes just the first word. replay.py follows these
calls and normal return at 0x44ae2a4 using the static instruction evaluator.
after.log includes visited helper entries, FDE bounds, sample input and
result bytes and hashes of complete ordered results.

Test results: 840/840 per profile. One ring row at index 3 of 4, occupied
or inserted before/after it, seven signed input pairs including both
overflow directions, ten binary64 patterns including NaN, infinity and
neighbors of 1e-7, four conversion settings. Compare logical key order and
all 48 bytes with no masks. 660 returns and 180 child stops (60 each).
In-memory JA to JAE at 0x44ae009 changed 22, seed offset 8 to 4 at
0x44ae085 changed 440. tests.log records 21 tests per profile, source
and lock hashes and tool versions. Local checkout prefix removed.

## Reproduce

From repository root, default linker. Build the debug library on the
base for the before.log probe, then rebuild both profiles with the change.

~~~bash
d=research/work-items/RE-001-node115-vault-weight-update
p=$d/packed-writeback
a=(--offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/vault)
for opt in '' --release; do cargo build "${a[@]}" $opt; cargo test "${a[@]}" $opt; done
rustc --edition=2021 $p/probe.rs --extern vaults=work/vault/debug/libvaults.rlib -L dependency=work/vault/debug/deps -o work/vault/p
PYTHONPATH=tools python3 -B $p/replay.py | diff $p/after.log -
PYTHONPATH=tools python3 -B $d/packed-prepass/replay.py | diff $d/packed-prepass/after.log -
for r in '44ad9e0 44ada30' '44add10 44ae0eb' '44ae293 44ae2a5' '3dda36e 3dda398' '44afcdd 44afce2'; do set -- $r; objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node; done
readelf -rW artifacts/node/115/hl-node | grep -E '00000000064(eabf8|e67d0|df568|df588|dfb50)'
~~~

Synthetic memory only. Assumes successful allocation, in-place resize
and temporary capacity growth to four, memmove/memcmp contracts and the
shared-memory amount harness's service boundaries. No tree weight maps,
allocation failure, unwind, physical layout equivalence, compiled matches,
placement or gate claims. Next join split debit to occupied reweight and
compare the subsequent basis and net writes.

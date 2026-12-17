# RE-010 #3925 vaults — two indexed views across debit and credit

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base e8560c59bf24aa5b21d07795faacb705493eae6b. MIT.

## Evidence

Change types: non-ui

Proof of change: the admission result in src/node115-vault-weight-update/lib.rs
previously had no consumer for the transfer's signed context stores.
Admitted::settle_indexed consumes it once, invokes the two movement helpers
in order, and forwards its saved aggregate to prepare_indexed with a fresh
amount view. A successful weight prepass calls settle_transfer. The probe
also uses amount_with_parameters at admission, before any movement.

Runtime logs: offline.log records ELF VAs and bytes from the transfer FDE
0x44ae810..0x44af2e1. The debit call at 0x44aed93 uses slot 0x64e7170
relocated to 0x447db40. The signed load of context+0x4a8 follows the call.
SUB and JO reach the saturating report at 0x44af13c before the store at
0x44aedac. The direct credit call at 0x44aeddd targets 0x4472ea0 and
precedes another load. ADD and JO reach 0x44af16d before 0x44aedf5.
RCX receives R12 at 0x44aee44. The 0x44ad9e0 weight FDE repeats lookups
only on positive delta. Its running child sum affects reports but the
saved caller sum drives redistribution. See sibling transfer-admission,
child-parameters and settled-record for the boundaries on either side.

The static move evaluator runs with callbacks supplying independent
synthetic balance writes at each helper return. These stress reloads,
without asserting that native helpers actually write those values. Each
fixture selects two sets of rows with common conversion and factor
parameters. Indexed lookup outcomes come from the parameter-amount
instruction evaluator via child-parameters. The weight call uses the
decoded signed overflow oracle and rational-reference.py to write the
two ratios, then resumes static caller evaluation for record updates.
A conversion trap ends the trace at that lookup. Compare the stop or
scaled return bits, ordered diagnostics, movement arguments and observed
balances, final context balance and all 96 record bytes. Both ring and
tree inputs have existing source and leader rows. No captured execution.

Test results: tests.log records toolchain, source digests and 18 passing
Cargo tests per profile. At both rustc opt-level 0 and 3 all 1024 joined
cases matched, with 495 returns, 97 pre-debit stops and 432 post-credit
stops. Zeroing the saved initial, wrapping subtraction or addition,
dropping post-credit children and targeting the vault changed 871, 171,
191, 230 and 495 results respectively. The admission replay still matched
its prior log. Compilation warnings from intentionally unused variables
in nested negative controls are expected.

## Reproduce from repository root

```sh
set -eo pipefail
p=research/work-items/RE-001-node115-vault-weight-update
q=$p/indexed-transfer
d=src/node115-vault-weight-update
PYTHONPATH=tools python3 -uB $q/replay.py | sed 's/ *$//' | diff - $q/offline.log
PYTHONPATH=tools python3 -B $p/transfer-admission/replay.py | sed 's/ *$//' | diff - $p/transfer-admission/offline.log
cargo test --locked --offline --manifest-path $d/Cargo.toml -q
cargo test --locked --offline --release --manifest-path $d/Cargo.toml -q
python3 -B $p/verify.py
sha256sum -c $q/MANIFEST.sha256
```

The indexed views are supplied fixtures. This does not derive the second
view from native debit or credit, establish native synchronization or
unwind behavior, or compare compiled extents. No masks, registration or
gate requested. Next trace which indexed fields 0x4472ea0 can actually
change before the second owner lookup.

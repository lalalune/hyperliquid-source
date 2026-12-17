# RE-010 #3925 vaults — capped source positions before debit

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Working base dc1195798cbd47131a5469c41300f992534257fd.

## Evidence

Change types: non-ui

Proof of change: src/node115-vault-weight-update/amount.rs formerly
converted all positions in mode 1. BaseFallback::source_rows selects
flag zero and mode 4 on the same store. Unlike the earlier separate
RE-001-node115-quantity-source projection, this comparison includes
continuation after returning overflow diagnostics and partial outputs
before bounds stops.

Runtime logs: offline.log contains original ELF VA bytes, FDE checks
and relative slots. In 0x446bdd0..0x446bf59 the cap comes from +0x509.
0x446be39 passes it through slot 0x64e6d20 to 0x3beb980..0x3bebd62.
The zero flag skips nonzero 32-bit tags before indexing. The selected
0x448b800..0x448b967 branch divides unsigned magnitude by the lesser
of the divisor and cap. Ring and tree inputs exercise the existing
static instruction evaluator adapted from sibling base-rows. The probe
compares all four words where produced, stop kind, failed index and
ordered diagnostic sites. No execution of captured code.

Test results: 1536/1536 at each rustc optimization level 0 and 3.
932 returns, 82 bounds, 258 zero division and 264 product stops.
Narrow tag, uncapped division, accepting every row and accumulating
quotient in the magnitude lane changed 352, 10, 990 and 508 outputs.
tests.log records source hashes, toolchain and both Cargo profiles.

## Reproduce from repository root

    set -eo pipefail
    d=research/work-items/RE-001-node115-vault-weight-update
    for p in capped-source base-rows; do
      PYTHONPATH=tools python3 -uB $d/$p/replay.py | sed 's/ *$//' | diff - $d/$p/offline.log
      sha256sum -c $d/$p/MANIFEST.sha256
    done
    for profile in '' --release; do cargo test --locked --offline $profile --manifest-path src/node115-vault-weight-update/Cargo.toml -q; done
    python3 -B $d/verify.py

Valid stores and returning reporters assumed. No compiled identity, masks,
registration or gate claim. Next connect the requirement sign guard,
subtraction and address-dependent reserve to transfer admission.

# RE-010 #3925 vaults — two-store conversion

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 2ce970427738df696bda3bee5cd6e7b455676f83.

## Evidence

Change types: non-ui

Proof of change: The extra term previously required a supplied tag and
amount. AmountStore<4>::convert in src/node115-vault-weight-update/amount.rs
now derives both from logical records. Factor is an inferred name for the
176-byte payload selected first. Its absence writes 01 09 before any user
lookup. A missing 32-byte payload instead succeeds with zero. For selector
zero, multiply words at +0x78 and +0x18 unsigned and floor at scale 10^14.
Selector one reads +0x58 and +8 and increments for a nonzero remainder.
A high quotient word returns error 3. The subsequent error 2 requires
a zero multiplicand with nonzero quotient, impossible for this divisor.

Runtime logs: offline.log contains complete ELF VA FDEs [0x3694920,0x3694ba9),
both direct ring searches 0x4556410 and 0x455b7b0 and wide division
0x63efec0 via RELATIVE 0x64dfaf8. The static vault_amount_helper115
evaluator follows all three calls. The caller at 0x44a9687 uses key
and selector zero. This packet tests key 8 inside seven sorted records,
including wrapped rings and leaf trees, with poisoned neighboring words.

Test results: 2048/2048 status and active payload pairs agree per build,
including 1024 factor misses and 48 overflows. Corrupting the factor
displacement, rounding branch and missing code changed 396, 240 and
1024 results. tests.log records the toolchain, sources and prior checks.

## Reproduce

Run at project root, default linker, unchanged Cargo.lock. The probe uses
rustc edition 2021 at opt levels 0 and 3. Trim trailing whitespace in logs.

```sh
d=research/work-items/RE-001-node115-vault-weight-update
s=src/node115-vault-weight-update
PYTHONPATH=tools python3 -B $d/extra-conversion/replay.py
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo test --offline --locked --release --manifest-path $s/Cargo.toml
for check in third-default amount-stores amount-sequence third-lookup; do
  PYTHONPATH=tools python3 -B "$d/$check/replay.py"
done
sha256sum -c $d/extra-conversion/MANIFEST.sha256
```

No captured execution, masks, compiled identity, ABI layout or gate claim.
Valid stores and boolean selectors only. Next connect the conversion to
the zero-key caller and trace error suppression through total saturation.

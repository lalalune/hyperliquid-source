# RE-010 #3925 vaults — third address through final amount

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 76eba07a3d7e056562cfa5371ba6851b5edb70d1.

## Evidence

Change types: non-ui

Proof of change: Previously the amount sequence required a third store
and externally supplied conversion. ThirdAmounts::finish in
src/node115-vault-weight-update/amount.rs takes the address key and
resolved base and held amounts. It joins the +0x88 index to the +0x58
factor store on the same context. Zero membership gates a second search
with both selectors zero. Errors contribute zero before unsigned addition,
division by 100 and signed addition. The callback API shares this final
arithmetic and still supports separately supplied conversion results.

Runtime logs: offline.log records full ELF VA FDEs including the amount
caller [0x44a9430,0x44a97af), third lookup via RELATIVE 0x64e6498,
its ring search and the direct conversion at 0x44a9687. The static
vault_amount_helper115 evaluator follows both calls in one run, including
both keyed searches and the division body. See sibling extra-conversion,
third-default and third-lookup for the individual call and data checks.
Synthetic memory uses one address differing only in the final byte on
misses, cold and ready defaults, seven keyed rows per store, wrapped
rings and leaf trees. The cold once hook installs the prior verified
default writes. The harness checks unchanged input heap on return.

Test results: 1024/1024 signed totals and ordered overflow events agree
in each build. Target traces bypass conversion 768 times. There are 128
factor misses, 32 wide overflows and 96 successes, including 16 with
unsigned then signed diagnostics. On 256 cases reversing the result-tag
branch changes 36 totals and shifting one extra bit changes 72. These
are in-memory corruptions. The invalid payload read by the reversed
branch is synthetic. tests.log records regression results and source hashes.

## Reproduce

Run at repository root with the recorded toolchain, default linker and
unchanged lock. Rust probes use edition 2021 at opt levels 0 and 3.
Logs trim trailing whitespace.

```sh
d=research/work-items/RE-001-node115-vault-weight-update
s=src/node115-vault-weight-update
for check in extra-total third-default amount-stores amount-sequence third-lookup extra-conversion; do
  PYTHONPATH=tools python3 -B "$d/$check/replay.py"
done
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo test --offline --locked --release --manifest-path $s/Cargo.toml
sha256sum -c $d/extra-{conversion,total}/MANIFEST.sha256
```

No captured execution, byte masks, compiled identity or gate request.
The first two map probes, base conversion, memcmp, returning diagnostics
and once service retain harness boundaries. Rust checks fallback presence
after return. The earlier third-lookup replay separately checks timing.
Next trace the base conversion at 0x3beb980 with both selectors one.

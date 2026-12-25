# RE-012 #3921 | Do equal vault counts select cached rows without reading live rows?

Info API, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference base 6f4c5183de0d0cd6555363cb39df9d6193a3db2c.
Only this packet changes. The live-count-poll replay ended at the branch.
Future-ready supplied both counts. Here the same machine carries the request,
stack and both actual poll results into the cache selection.

## Reproduce

From the root on Linux x86-64 with Python 3.12.3 and rustc 1.95.0
(59807616e), run

```bash
set -e
p=research/work-items/RE-012-node115-vault-summaries-cache-read/equal-count-selection
bash "$p/run.sh"
sha256sum work/i3921/equal-{a,b}/rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two locked offline release builds of src/node115-info-vault-summaries-select
use ../builder-selection/batch.rs with thin LTO and overflow checks.
Both 15-line Rust outputs hash to
3240e5de411f14f2e54523b1545b1da1efe6818d9b54e54c7b39cf8ba54cb851.
Only reconstructed Rust runs natively. Python interprets selected ELF bytes.

## Evidence and results

- Change types: non-ui
- Proof of change: offline.log records exact FDE spans and hashes, then
  comparisons and a representative trace of unique VA, bytes, operation
  and successor edges. See ../disassembly.llvm.txt for the caller.
  From state zero at 0x2969340, restore the post-copy register file in
  place of the previous count injection. The live poll reads 6 from
  table +0x15a0 with head 91 and capacity 97. The cached poll through
  0x29b8740 reads 6 from cache +0x6c0 with capacity 13. The comparison
  at 0x29694b4 reaches 0x2969615. Any modeled access to the entire live
  row backing range fails the replay. The cache header survives and
  the caller receives the staged vector before state 1 at future +0x25.
- Test results: 60/60 exact Rust line comparisons per build across five
  clocks around two hours, three leader choices, two live byte fills
  and both forced collector sites (0x2a4a6af and 0x2a4a9cf).
  Fields include cutoff, length, capacity, ordered names, milliseconds,
  TVL bits, closed flags and child keys. Addresses are checked separately.
  Five of five in-memory mutations rejected per build cover head vs length,
  capacity vs length, inverted equality, request capture and completion tag.

This supports reuse even with different backing bytes at equal count on
these paths. The fills are synthetic sentinels, not valid live vaults.
Timing, equity, allocation and local xadd effects are modeled. Payload
acquisition and release are skipped as in future-ready. No contention,
refresh, cancellation, wire serialization, compiled identity, relocation
closure or gate claimed. Next trace acquisition through release on the
untracked fast path without forcing either collector site.

# RE-004 #3913 · The first argument of 0x3c10000

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3a2ab957b183a2955a8848616ff36a956d078d9c. ELF virtual addresses.

**Inference.** All three observed calls pass the start of the inline
SpotClearinghouse representation. The named reader accounts for the entire
0x5f0-byte field. No separate pointer load, prefix adjustment or extra
storage for a wrapper appears here. A transparent or otherwise identical
wrapper, source method declaration and nominal Rust type remain undecidable.
This supports probable R4 risk review only. The fees registration remains unchanged.
At this baseline, research/progress.json records 72/92 accepted gates
overall and 3/4 for fees, with identity false. The older generated
docs/PROGRESS.md still shows 76/92 overall and 4/4 for fees.

## Evidence

The earlier fee-credit dispatch packet identifies the three calls. The
Locus MessagePack readers packet records the field table. The additional
test joins both to two distinct parent layouts and checks the receiver
boundary independently of the fill's internal accesses.

* At 0x1ac8ae3 and 0x332dc2e the Locus readers call 0x197a6c0 and
  0x31b5450. Each pair references separate relocated descriptors naming
  Locus (16 elements) and SpotClearinghouse (14). On the selected success
  edges five qwords and a 0x5c8-byte tail reconstruct the child at
  rsp+0x2810. The assembly blocks at 0x1acd3c3 and 0x3331360 copy
  0x5f0 bytes to +0x2e58. The 0xa10-byte transfer from +0x2e00 to
  +0x1c98 places it at 0x1c98 + 0x58 − 0x1c70 = 0x80 in the 0xba0-byte
  record. The adjacent 0x150-byte copy at +0x3448 starts exactly at
  record+0x670. The 24-byte field and 0x190-byte copy follow at +0x7c0
  and +0x7d8. These constructor measurements cover the smaller layout.
* Writer 0x2a8b860 passes +0x80 under `scl` to 0x22e6790. Both writers
  below pass +0x80 under the same key to 0x5aefeb0. The two child bodies
  use count 14 and agree on all 21 selected R14 memory/base operands
  including +0, +0x10, +0x370 and +0x5e0. Both parent variants pass
  +0x670 to the same `blp` helper. The neighboring fields discriminate
  the layouts even though the child address alone cannot.

| Parent writer | cls | scl | ftr | Driver → call via 0x64e5b60 |
|---|---|---|---|---|
| 0x5480950 | 0x7c0 | 0x80 | 0x7d8 | 0x241a3c0 → 0x241abca, 0x593cad0 → 0x593d2c3 |
| 0x5481900 | 0x1330 | 0x80 | 0x1348 | 0x593be40 → 0x593c633 |

Each driver saves input RSI+0x80 at rsp+0x28 and the independently
varying ftr address at rsp+0x68, then loads RDI and RCX respectively.
RSI+0x90 is separately saved and agrees with the target's RDI+0x10.
The slot has RELATIVE addend 0x3c10000. The check excludes intervening
direct fixed stack stores to the two slots. It assumes ordinary ABI
preservation and no hidden alias writes. This is selected instruction
and data evidence, without exhaustive CFG, caller or helper closure.

## Replay

From the repository root with Python 3.12.14, Capstone 5.0.7 (x86-64
Intel syntax) and pyelftools 0.33. MIT proof.py reads static data only.
FDE lengths bound the linear decodes. Eight changed operands and three
wrong layout assignments must fail at the expected PCs.

```sh
set -eo pipefail
p=research/work-items/RE-004-i3913-compiled-3c10000-115
python3 -I "$p/proof.py" baseline | diff -u "$p/baseline.log" -
python3 -I "$p/proof.py" | diff -u "$p/new.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Original candidate 234/4750 unequal bytes, existing placed body 0/4750
unequal, no masks. No new compiled bytes, dependency graph, execution,
whole-ELF comparison, registration or gate credit.

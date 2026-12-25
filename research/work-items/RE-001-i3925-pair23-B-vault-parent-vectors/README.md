# RE-001 #3925 parent vault distribution and withdrawal

Component `vaults`, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `979e2fa219541d989738686f494d3d5c00d0d557`. What changes when
the amount is accumulated over child keys or the depositor store is a tree?

## Reproduce

From the repository root on macOS with Python 3.12.14 and GNU objdump
2.47.20260726. Static ELF reads and offline interpretation only.

```sh
p=research/work-items/RE-001-i3925-pair23-B-vault-parent-vectors
python3 -B "$p/verify.py" > work/parent-vectors.json
cmp "$p/verification.json" work/parent-vectors.json
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
objdump -Mintel -d --start-address=0x44a97b0 --stop-address=0x44aad40 artifacts/node/115/hl-node
objdump -Mintel -d --start-address=0x44abfb0 --stop-address=0x44ac60e artifacts/node/115/hl-node
```

## Evidence

`verification.json` retains full FDE hashes, raw RIP-relative call bytes,
resolved slots, input/output rows, every additional and missed PC and two
in-memory byte controls. Coordinates are ELF VAs. The withdrawal gate calls
through 0x64eaae0 at 0x44aba41. 0x2bddda6, 0x54a569f and 0x54a62df call
through 0x64e7888. The script checks each against the relative relocations.

* 0x44abfd3 and 0x44ac1d5 request amounts for the vault and ordered children.
  The 11-key depositor tree distinguishes a separator hit, both subtrees,
  a gap and a right-edge miss. Absent keys skip the summary call. With a
  null lookup and lazy state set, present keys use 0x64fda80. Mutating
  0x44ac1de from ADD to SUB changes 52 to 48.
* 0x44a9815/0x44a9a4b and 0x44a9ca7/0x44a9eb1 perform two independent
  ordered traversals around the debit at 0x44a9c51. The explicit 10,000,000
  case sets +0xb4 when the second sum is zero, including nonzero terms
  cancelling. A zero parent and +1 child leave it clear. Inverting JNE at
  0x44a9f32 flips that result. The closed meaning is inferred from callers.
  The real 0x4505330 iterator replaces the old hook over wrapped, contiguous,
  tree and empty stores (70/146 instructions). The two default rows pay
  2,500,000 and 7,083,334 plus 416,666 commission. Counter +0x4a8 nets to zero.
* With synthetic weights 0.75 and 0.50 the residual requires 2,500,000.
  One unit short, 0x44aa8c4 constructs 0x34 for 0x44e0810, skips the
  0x44aaa31 debit and returns 0x1a2 at 0x44aab1c with counter +2,500,000.
  Exact funding returns the counter to zero. This pair probes the branch
  contract only. Admissibility of such weights is unproved.

## Implementation and comparison

The script reinterprets the original 134 and 61 TSV rows with
RE-001-node115-vaults-behavior-vectors and checks their exact contents
and missed sets before combining PC sets. The new rows retain its output
schema except the diagnostic row, which records actual callback amounts.
Reported commission totals are Python sums of callbacks. The external
amount, margin, ledger, map, diagnostic and runtime hooks remain models.
Inputs include synthetic overflow extremes and independently supplied
post-debit amounts. No Rust comparison, byte mask or identity credit.

| FDE | Baseline | With full structures including stress | Plus sparse probes | Plus malformed count |
| --- | ---: | ---: | ---: | ---: |
| 0x44abfb0 | 147/382 | 336/382 | 366/382 | 368/382 |
| 0x44a97b0 | 535/1130 | 930/1130 | 990/1130 | 992/1130 |

## Results and limitations

Sparse height 8/9 projections use empty internal links solely to exercise
unrolled descents. Inflated lengths reach unwrap hooks. Neither group
establishes valid-state coverage. The distribution denominator excludes
18 unwind instructions as in the original packet. 14 and 138 instructions
respectively remain unobserved even including these probes. The leader
reserve clamp at 0x44ac494 cannot bind for signed i64 input multiplied
by 0.05/0.95. Other misses include padding, panic tails and distribution
delta-map tree lookup. Next, replace the insertion hook with a validated
tree-producing path. No gate requested.

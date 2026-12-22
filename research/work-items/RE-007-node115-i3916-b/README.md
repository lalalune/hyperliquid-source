# RE-007 #3916 · Stored order price refusal across three #115 callers

Can the best opposite quote produce an actual `opp` refusal when a timed
quote expires? Which bytes reach risk and which reach the rejection record?

Linux x86-64 #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial inspection bf0aa906413e5f939677e90712503e713629347f.
Replay base 2014a59d0c9c9b36d5c2e21766adff8f8faa6645. Component risk, with orderbook and exchange edges.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log) retains 40 cases at three sites,
  120 agreements, 18 opposite refusals. All four in-memory instruction
  controls diverge. Python 3.12.3, rustc +1.95.0 (59807616e), GNU objdump 2.42.
  make doctor reported no Ghidra. make verify authenticated the artifact
  and verified imports but timed out at verify_packets.py.
- Proof of change: [activation-model](../RE-006-i3915-activation-model/README.md)
  inferred the string choice but reported no opp vectors.
  [price-band-gate](../RE-007-i3916-risk-price-band-gate/README.md) entered
  the gate directly. Here the best reader, selection, clock copy, actual
  gate with timed lookup, returned AL branch and refusal stores are interpreted
  together. The first caller also uses a different reader and string pool.

From the repository root with the pinned artifact and existing work directory

```sh
d=research/work-items/RE-007-node115-i3916-b
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/replay.py" > work/i3916-b.log
diff -u "$d/offline.log" work/i3916-b.log
```

The replay compiles model.rs in a temporary work directory with
`rustc +1.95.0 --edition=2021 -O`, runs only that independent Rust model
natively and reads the ELF as data via tools/x86_115.py. It reuses the
prior gate fixture builder and decoder extension. Its run adapter captures
the slice result and returns a dummy success to the fixture builder only.
Inspection also used `python3 research/work-items/RE-007-node115-risk-rank-collect/callers.py 0x4488e00`
and `objdump -d -Mintel --start-address=0x23e0ef0 --stop-address=0x23e33aa artifacts/node/115/hl-node`.
The seed list was empty. FDEs checked against work/index/node-115-fde.tsv
and reparsed from the digest-bound ELF during replay.

## Observations

| Caller | Direct call to best pair | Gate through 0x64e5a70 | AL zero | AL nonzero |
|---|---|---|---|---|
| 0x23e0ef0 | 0x23e1ab8 → 0x22f6af0 | 0x23e1b3b | 0x23e1c5c | 0x23e1b49 |
| 0x58ef750 | 0x58f04b1 → 0x50eb690 | 0x58f053a | 0x58f05ed | 0x58f0548 |
| 0x58f1c20 | 0x58f2981 → 0x50eb690 | 0x58f2a0a | 0x58f2abd | 0x58f2a18 |

Both 600-byte readers have [placed builds](../RE-006-best-price-22f6370/README.md).
They take book+0xa8 in RSI, book in RDX and return two magnitudes via
RDI at rsp+0x390 (first) or +0x380 (others). Fixtures put signed first
keys at head 1 of capacity 2, stride 136, with an empty or single opposite
level. Index side XOR 1 supplies the candidate. Zero falls back to the
limit. Side 0 takes the smaller unsigned price, side 1 the larger.
Only strict improvement selects opp. Equal prices keep limit.

The same stack buffer becomes the 12-byte copy from exchange+0x60.
At 0x4488e00 the replay checks RDI house, ESI byte from exchange+0xb9a
(+0x170a for 0x58ef750), RDX asset from book+0x110, ECX side, R8 price
and R9 clock pointer. Every trace visits 0x38bb170. With mark 100,
explicit width 0.25 and timed 120, a bid limit 150 checking ask 126
passes at 60 s and fails at 60 s + 1 ns. Sell limit 50 checking bid 74
does the same with timed 80. Prices 125 and 75 pass at the stale boundary.

On refusal the output holds tag 2^63+1, price, string pointer and length
at offsets 0/8/16/24, then the supplied id at 32, 20 bytes at 40 and
side at 60. The replay dereferences the string (opp length 3 or limit
length 5). Controls at the second caller change the side index, nanos
source, distinctness test or AL branch separately. The clock equality
assertion is relaxed on mutants to measure downstream differences.

## Inference and limits

Names follow src/exchange/src/perp_activation.rs and perp_match_entry.rs.
The three slices support the same PriceRefused mapping. No full type or
upstream reachability claim. Synthetic live-ins begin after slippage
calculation, with Main unflagged asset 1, same-day timestamps, mode 1,
and no tree traversal. Stops precede cleanup or accepted processing.
No fill, settlement, missing-row or full activation claim. No whole
function rebuild, normalization, new registerable window or gate change.
The supplied lalalune #3916 checklist remains open in scope despite stale
items such as the already compared 0x3914de0 rank scan. Hosting state
was not queried.

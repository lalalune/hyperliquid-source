# RE-010 #3919 · Signed row preparation in the trading handler

Question for i3919-a — how does the handler reserve IDs and derive each
row's side bit, integer price, size and bounded product before event assembly?

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial review at bf0aa906413e5f939677e90712503e713629347f, replay baseline
fb70a31a1abb64d7b659372828a5ff54f225d06f. The supplied lalalune #3919
checklist remains applicable. Main lists 903 exchange windows and 3/4 gates,
and no registered 0x5570660 body. The seed catalogue has no inferred seeds.
RE-001-node115-loc-edge-55718e8 establishes the impl_trading.rs:903 edge.
RE-010-node115-twap-order-handler addresses another entry. Existing
perp_order_ids.rs saturates ordinary limit IDs. This packet adds a separate
group reservation and signed adjustment implementation linked to the real
node115-assets crate and compares the two slices below. No hosting query.

## Observations

The authenticated FDE is [0x5570660,0x5571e6f). Direct callers include
0x523d8a1 and 0x54d3f7a in FDEs starting 0x523d6b0 and 0x54cfa90.
The 104-byte group supplies a row pointer/count at +24/+32 and two
words at +48/+56 via 0x5570fc1..0x5571120 to stack +0x160/+0x168.
At 0x5570fe7..0x55710bf the count determines a u64 vector. Each slot
gets the previous exchange +0x38 counter, incremented with saturation.
This precedes the row checks even for zero sizes. The pointer and count
are restored at 0x55711eb..0x5571208. Row stride is 24 at 0x5571799.

Starting at 0x557126c the middle word zero skips to 0x5571786.
Otherwise its sign sets the byte at stack +14. The unsigned magnitude
of the last word divided by the unsigned group divisor in binary64
(zero ratio for divisor zero) is multiplied by the signed scale.
The clamp and truncation use constants at 0x459808, 0x459360 and
0x458e50. Signed subtraction reports overflow and saturates on the
returning path. The result is forced to at least +1 or at most -1
according to the middle word. Divide magnitudes with a minimum quotient
of one. After the constructor call the unsigned product must fit at
most 2^63−2. Failure branches to 0x55718db. Success saves the quotient
and first row word by 0x557152a. Later stores at 0x5571592..0x55715ba
place quotient, first word, absolute size and product in sequence.

## Interpretation and limits

ID, price, size and notional are inferred from usage. No claim about
the business meaning of scale, row key or specific TWAP versus trigger
routing. The harness interprets ELF instructions through tools/x86_115.py
and resets the row inputs independently. It assumes successful allocation,
returning overflow notification and an opaque returning 0x50ea830 preserving
callee-saved registers. It compares the counter and vector, skip, sign,
quotient, magnitude, notification count and product or limit edge.
It does not simulate intervening calls, prove that every row executes
after a prior failure, evaluate constructor output, or resolve cleanup,
panic, events, the other copies or whole exchange behavior. No identity
window, registration candidate or gate change.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, GNU objdump 2.42, rustc 1.95.0
(59807616e), Cargo 1.95.0 (f2d3ce0bd). From repository root:

```sh
make doctor
make verify
objdump -Mintel -d --no-show-raw-insn --start-address=0x5570660 --stop-address=0x5571e6f artifacts/node/115/hl-node
bash research/work-items/RE-010-node115-i3919-a/replay.sh
(cd research/work-items/RE-010-node115-i3919-a && sha256sum -c MANIFEST.sha256)
```

Doctor passed. Verify passed pinned artifact and import checks then failed
on the preexisting tools/elf_index.py packet digest. Full checks centralized.
Replay builds only local Rust offline, compares 10 groups (38 rows) including
odd/even counts, sign reversals, both division widths, binary64 rounding,
signed extremes and adjacent limit values, then diffs the retained log.

Proof of change: [row.rs](row.rs) and [compare.py](compare.py).
Inverting the direction branch changes 23 to 1, the product branch rejects
2^63−2 and the second saturation move permits wrap. An initial first-move
mutation was insensitive because the first increment already yielded MAX.
The second increment exercises actual overflow.

Runtime logs: [offline.log](offline.log). Input lines give starting counter,
count then repeated size/value/divisor/scale. Output gives next counter and
reserved vector then ID and skip or sign/price/size/report count/product.
Only the independent Rust program runs natively.

# RE-006 #3915 · TwapState byte visitors and the Time call

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 704ffbc082. Do both markets reach the same sequence layout through
the six TwapState parents? Why do the parents still differ?

## Evidence

ELF virtual addresses. Each visitor is the complete 1,184-byte FDE at
the indicated start. All six parents call their visitor at +0x6cd and
the same TwapSchedule decoder twice, at +0x4d7 and +0x11d3. The market
assignments follow those schedule targets through the price paths in
RE-006-order-readers-19c5200. Each visitor references the seven-element
TwapState record at operand +0x28, resolved string 0x458360, and the
Expected vtable at +0x2f. The visitor calls the User, TwapSchedule,
Time, Sz and Ntl byte readers via operands +0x71, +0x146, +0x269,
+0x325 and +0x3ca. These names are inferred from the linked schema.

| Parent | Call | Visitor | Market | Schedule | Time adapter |
|---|---|---|---|---|---|
| 0x196e3a0 | 0x196ea6d | 0x1843d80 | Spot | 0x1a255a0 | 0x269ee20 |
| 0x1991010 | 0x19916dd | 0x1844220 | Perp | 0x1abb2f0 | 0x269ee20 |
| 0x3382be0 | 0x33832ad | 0x2fca7c0 | Perp | 0x3397bc0 | 0x3d4f3c0 |
| 0x30a0690 | 0x30a0d5d | 0x2fcac60 | Spot | 0x32c8460 | 0x3d4f3c0 |
| 0x4a356d0 | 0x4a35d9d | 0x481bd00 | Spot | 0x4a0da80 | 0x4e36ad0 |
| 0x4b4cc00 | 0x4b4d2cd | 0x481c1a0 | Perp | 0x48f8db0 | 0x4e36ad0 |

Each 7,037-byte parent calls a 17-byte adapter at +0xa09. It loads the
address of Time at 0x459f78 and the length four, then jumps to a wrapper
whose +0x3c call reaches the same helper as the parent's +0x1141 call.
In the compiled 7,049-byte parent the seven-byte LEA and five-byte MOV
are in the caller at +0x9fe and +0xa08. This accounts for the size
difference at that site. Other parent operands and full semantics are
unresolved. offline.log preserves both hashes and the instruction spans.
The parent extent check rejects all six and gives no parent credit.

## Reproduce

Use the unmodified RE-008-fam-a-order-decoders/state build commands in
RE-006-order-readers-19c5200/README.md through the end of its build loop.
Linux x86-64, rustc 1.95.0, 16 CGUs, ThinLTO, overflow checks, locked
offline dependencies, GNU c++filt, pyelftools 0.33 and Capstone 5.0.7.
From the repository root, static only.

```bash
set -eu
p=research/work-items/RE-006-state-bytes-1843d80
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/states.py" work/book-a work/book-b >work/twap-state.log
cmp "$p/offline.log" work/twap-state.log
python3 -B -m unittest tests.test_fam_a_order_decoders_115
```

Use --generate for windows.json and bodies.bin or --register followed
by make catalogue for the six replacements in fam-a-order-decoders.json.

## Results and limits

All 16 object pairs agree. Both market symbols have the same raw code
and relocation shape. The six physical copies have 6,578/7,104 equal
bytes before placement. Each has 23 four-byte RELA operands.
layout.txt records length, first operand offset per symbol and the six
addresses in table order, inferred from the target. Applying S+A-P with
those addresses and reusing bindings gives 7,104 equal bytes with no
masks. The CIE and FDE bytes match, without LSDA. The serde_core source
location uses the target vendor path and length. Short, long, shifted
fields, every single-byte flip and damaged frame fields are rejected.
Direct helper comparisons check differences outside their own RELA
fields. The indirect overflow helper is checked via the GOT. No extra
helper credit, transitive closure, full layout, runtime or gate claim.
Next distinguish the two Time paths in the six parents.

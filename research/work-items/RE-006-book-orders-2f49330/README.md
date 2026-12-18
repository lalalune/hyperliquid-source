# RE-006 #3915 · BookOrders and the Slab byte visitor

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1ea4c907f5. Are the shorter Book readers calling Slab directly?
Can the same compiled visitor account for both wrapper lengths?

## Evidence

ELF virtual addresses. The Book readers pass the same ten-byte name
twice, at 0x5ed698 for the lower pair, 0x7d3be2 for the middle pair
and 0x937fd4 for the upper pair. The lower call sites are +0x503 and
+0x1a30. The others are +0x500 and +0x1a25. All six callees compare
the length with ten and compare the two pieces of `_ExtStruct`.
Thus the shorter calls still enter the newtype decoder for BookOrders.
Each wrapper calls the same entry vector reader at +0x2c8 and +0x4ca.
The binding of these generic helpers to Entry is inferred from the
compiled symbols and RE-001-node115-book-entry-visitors.

| Market | Book | BookOrders | Bytes | Entry vector | Slab visitor |
|---|---|---|---:|---|---|
| Perp | 0x1adb670 | 0x17ef280 | 6776 | 0x19f9400 | 0x1827360 |
| Spot | 0x1b68ce0 | 0x17deff0 | 6776 | 0x1ab94b0 | 0x18270a0 |
| Perp | 0x31f1170 | 0x2f74830 | 6891 | 0x32ddf30 | 0x2fabc40 |
| Spot | 0x325b610 | 0x2f49330 | 6891 | 0x333d090 | 0x2fab980 |
| Perp | 0x49c4280 | 0x47bdd50 | 6891 | 0x49b40b0 | 0x47fee50 |
| Spot | 0x4ad3210 | 0x47ad9e0 | 6891 | 0x4973600 | 0x47ff110 |

Market labels follow RE-006-open-orders-1a90990/paths.txt. The replay
checks the incoming call into each Book. The four longer wrappers have
GOT slot 0x64e26a8 for Spot and 0x64e2728 for Perp at operand +0x164.
All six Slab visitors are complete 699-byte FDEs. Each references
"struct Slab with 3 elements" and adds 0x110 to R13 at +0x226.
The +0x273 multiplication uses the same stride for deallocation.
The calls to the visitor occur at +0x79d in the shorter wrappers
and +0x77e in the longer ones. incoming.txt records caller start,
instruction and destination for 14 rel32 calls found by scanning
.text and verified by decoding from FDE starts. The four long
wrappers and all six visitors are the only measured windows.
windows.json gives half-open ranges and the original comparison.

## Reproduce

From the root on Linux x86-64 run the build loop through `done`
in [the reader packet](../RE-006-order-readers-19c5200/README.md#reproduce).
Use its RE-008-fam-a-order-decoders/state source, Cargo.lock, rustc
1.95.0, ThinLTO, overflow checks, 16 CGUs, GNU c++filt, pyelftools
0.33 and Capstone 5.0.7. No captured binary runs.

```bash
set -eu
p=research/work-items/RE-006-book-orders-2f49330
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/slabs.py" work/book-a work/book-b >work/slabs.log
cmp "$p/offline.log" work/slabs.log
python3 -B -m unittest tests.test_fam_a_order_decoders_115
```

Use --generate to regenerate windows.json and bodies.bin or --register
followed by make catalogue for fam-a-order-decoders.json.

## Results and limitations

All 16 paired objects agree. The two raw bodies match 29,764/31,758
bytes across ten physical FDEs. The replay takes the target-assisted
symbol or GOT addresses in layout.txt, grouped by body size and first
operand offset, with columns sorted by start within each size. Reusing
these bindings and applying S+A-P to all 536 RELA fields gives 31,758
equal bytes with no masks. This tests a proposed layout. The replay
checks all CIEs, FDEs, LSDAs, four sets of 225, 18, 5 and 18 signed
dispatch entries, field names, Expected vtables and panic records.
The latter use the target vendor prefix and adjusted path lengths.
Short or long extents, single-byte changes, shifted operands, corrupt
table entries and changed exception records fail.

The 6,776-byte wrappers remain unmatched. They reserve 0x1d8 bytes
on the stack instead of 0x1e8 and call 0x23267e0 at both +0x55e and
+0x5e4. The longer readers converge on shared cleanup paths.
The helpers at 0x30273d0 and 0x3014cc0 have two differing bytes
outside RELA at +26/+27 and +53/+54 respectively. Other helper
comparisons check bytes outside their relocation fields. No extra
helper, transitive, runtime, full-component or gate claim. Next
resolve the different unwinding paths for the 272-byte entries.

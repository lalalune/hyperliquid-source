# RE-001 #3929 · Signed decimal adjustment and the last unused square

Action dispatch. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e558ef9e57044b574eaedf34351c5647cdc0fb97. ELF virtual addresses,
exclusive ends. The [product comparison](README.md) established the
four-limb multiply and left the alternate exponent and overflow edges open.
The [transfer study](../RE-010-i3929-spot-send/) concerns the amount reader
at 0x2c00460. Here the adjustment is a separate byte in its caller.

## Static evidence

In [0x2bfd360,0x2c0045a), 0x2bfec7c selects a 344-byte row. With the
+0x12c tag equal to 1, the code copies 20 bytes starting at +0x12d.
The next byte at +0x141 is zero-extended into EDX. TEST DL,DL supplies
both flags. The sign branch at 0x2bfecd3 selects division. On fallthrough
all intervening instructions preserve ZF through JNE at 0x2bfed1e.
Zero supplies a factor of one, bypassing the loop. Positive values reach
0x2bfeda8 without writing DL. The separate immediate 10 at 0x2bfeda6
is upstream of this join on only the other path.

The [verifier](scale.py) follows three calls to 0x2ccddc0 and the flag
uses through the loop. Assuming the product returns low 256 bits and a
0/1 overflow byte at result +32, the two flags have different lifetimes.

* The odd-bit product at 0x2bfedf8 updates BPL with its overflow,
  prior BPL and **earlier** base overflows in BL. MOVAPD between OR
  and SETNE preserves flags.
* The unconditional square at 0x2bfee62 accumulates its overflow
  into BL. After SHR terminates the loop only BPL selects 0x2bff04a.
  At exponent 64, the selected factor 10^64 fits, though the final
  unused square 10^128 overflows. Treating either flag as fatal here
  would incorrectly discard exponents 64 through 77.
* Exponent 78 fails even for amount zero. The later amount product
  at 0x2bfef39 has an independent overflow test. At 77, amount 1
  fits and 2 fails. These are arithmetic bounds, with no assumption
  that a particular metadata value occurs in a live row.

For negative bytes, NEG AL yields a magnitude in 1..128. Conditional
factors 10, 100, 10000 and 100000000 handle the low nibble. Above 15,
the upper bits must encode exactly 16 and multiplication by 10^16
must fit a qword. Magnitudes 20..128 go to 0x2bff04a. At 0x2bff018
the high half of the OR of amount and divisor selects a 32- or 64-bit
unsigned divide. Both require remainder zero to reach 0x2bff1a5.

## Reproduce and limits

Repository root, macOS arm64, Python 3.14.5, Capstone 5.0.7 in x86-64
detail mode, pinned local ELF. [Output](scale.log) retains raw sampled
instructions, 18 rejected bit flips and boundary results. The integer
model checks 1,509 pairs across all 256 bytes against direct powers
and exact division. None denotes the common 0x2bff04a edge.

```sh
p=research/work-items/RE-001-node115-residual-spot-product
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/scale.py" | diff -u "$p/scale.log" -
python3 -B -m unittest discover -s tests -p test_spot_scale_flags_115.py
```

Static slice with ordinary SysV register preservation. No captured execution,
new build, additional byte credit, units, caller reachability or gate claim.
Next bind the source of the +0x141 byte in the row producer.

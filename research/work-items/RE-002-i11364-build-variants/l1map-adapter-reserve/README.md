# RE-002 #11364 · Which reserve calls clean up locally?

Foundation, Linux x86-64 node #115, ELF virtual addresses.
Target SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 8ccc65e1036043bbcfe6942e8ce9e3b53498772f. Static only.

## Reproduce

From root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
(59807616e). Reuse the saved locked release ThinLTO objects or
produce them with the first bash command.

~~~sh
d=research/work-items/RE-002-i11364-build-variants
bash "$d/l1map-visitor-frames/build.sh"
b=$d/l1map-adapter-reserve
python3 -B "$b/reserve.py" >work/i11364/res2
cmp work/i11364/res2 "$b/reserve.log"
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: Extends the two vector adapter edges into reserve and finish_grow, then compares other callers' actual landing pads, deallocation and resume destinations.
- Runtime logs: [Offline replay](reserve.log) records object hashes, code, raw CIE/FDE and LSDA bytes, filters, header rows, relocations, negative bindings and selected target disassembly.
- Test results: Repeated replay agrees on 16 complete bodies and unwind pairs including four LSDAs. All 16 require relocation masks, 6596 of 7000 bytes fixed. Reject short bodies and low-bit changes at every fixed and LSDA byte. Each of 23 redirected call fields passes masked code equality but fails the destination check. A shifted literal fails.

## Comparison and observations

Scan FDE starts in [0x5c70000,0x5cb0000) for E8 fields reaching
0x5c7f850 and check those offsets against linear Capstone decoding.
Of 26 callers, 14 bind in the selected std/core definitions and 12
have no compatible body. The totals above add reserve and 0x5c8b9f0.
Both 0x5ca8b10 and 0x5ca92d0 admit write_all and write_str. Sorting
selects a representative for replay only. Mask four bytes per object
relocation. Resolve PC32 and PLT32 by subtracting the addend from
the displacement plus field VA. GOTPCREL retains unresolved import
slots. Compare unwind references by referent.

Thirteen bound calls lack a local LSDA, including the byte adapters
0x5ca5b30 and 0x5cace50 passing alignment and size one. In reserve,
carry at +14 leads to zero EDI and the call at +110. Failure from
finish_grow forwards the two result words at +124. Both reach
0x141e264. Neither reserve nor finish_grow has an LSDA.

Ten calls select action zero with nonzero landing offsets using
return PC minus one. All four callers can reach 0x635de30 with
zero flags and resume at 0x63f0a50. Offsets below are decimal.

* 0x5c83130 +717 checks two saved sizes with separate release calls.
* 0x5c93da0 +1788 uses a shift and LEA for 24 times capacity,
  agreeing with size 24 and alignment eight at the reserve call.
* 0x5c9a0a0 +409 skips release on zero capacity.
* 0x5ca08c0 has two calls selecting +784 and five selecting +786.
  EB 00 at +784 joins +786. Fields +204 and +217 have addends
  +5 and -4. The two 16-byte loads overlap by seven bytes in the
  same 25-byte build-id directory prefix at 0x949e81.

## Limits

No execution, proof of branch feasibility, indirect caller census,
allocator closure or linked section equality. Existing registry
entries cover key bodies. No new registration or gate requested.
Next test the two unbound 321-byte probe neighbors at 0x5c7f8e0
and 0x5c7fb80 against other std build variants.

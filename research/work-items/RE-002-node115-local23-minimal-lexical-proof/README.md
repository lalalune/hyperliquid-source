# RE-002 #3929 — distinguish minimal-lexical at the binary64 consumer

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
Repository and vendored source revision `96123f3d0b4046c625a70361732835c35dad9207`
Component scope is vendored-crates. Can the complete power table identify minimal-lexical 0.2.1 in this parser?

**No.** The table is an exact match but the observed consumer follows Rust core's decimal reparse path. The existing RE-002-node115-lemire-powers-source result identified the core helper and table. The additional evidence here is the collision with the vendor data, the incoming calls, the retry ABI and the destination on disagreement.

## Observations

Addresses are ELF virtual addresses before load bias. The verifier checks ten raw target windows against their catalogue SHA-256 values and decodes from each window start. Names below use those existing catalogue identifications. No instruction operands or data bytes are masked.

* Six `ff 15 disp32` calls in .text resolve through the R_X86_64_RELATIVE slot 0x64e0048 to f64 FromStr at 0x16876b0. They include the size text parser at 0x3be4c00 and decimal fallback at 0x4309a48. The log lists all six. This scan covers this encoding and slot only.
* At 0x16876fb the call via 0x64e1f40 reaches parse_number at 0x16822e0 with output at rbp−0x348. The caller checks byte +17 against 2 and loads two 64-bit words at +0 and +8. The calls at 0x1687793, 0x16877b4 and 0x16878a4 pass these as RDI and RSI to 0x167c730. Its signed 64-bit comparisons bound q to [−342,308]. The second call increments w with `49 ff c6` when the flag low bit is set and EDX is nonnegative.
* The retry compares RAX and EDX with the saved first result. Both equalities must hold. At 0x16877d4 `0f 84 db 00 00 00` takes disagreement to 0x16878b5. A negative first result also reaches that block via 0x16878a9. It passes scratch storage and the digit slice in RDI/RSI/RDX through 0x64e1f38 to parse_decimal_seq at 0x1681ea0. The helper has a literal (0,−1) return at 0x167c7c2.
* The load at 0x167c775 resolves through 0x64e1e98 to 0x46f8d0. The shift by four and multiply offsets 0x1560 and 0x1568 select the two limbs of row q+342. Independently packing all 651 pairs from `src/node115-db/vendor/minimal-lexical-0.2.1/src/table_lemire.rs` gives one full occurrence in the file, 10,416 equal bytes and zero differences. Both hashes are in offline.log.

## Source contrast and limits

The adjacent nom-7.1.3 manifest declares minimal-lexical. In src/number/{complete,streaming}.rs all four parse_float references are inside block comments. Active float and double use ParseTo, whose str and byte slice implementations in src/traits.rs use FromStr. This source check is specific to these files and establishes no nom caller in the target.

The MIT/Apache-2.0 vendor's src/number.rs uses i32 for q. Its src/lemire.rs recomputes an extended approximation on disagreement. The independent native probe uses an internal Number at a binary64 midpoint, with q=0 and w=10000000000000001024. Increasing w by one changes the rounded mantissa by one. Toggling many_digits changes the returned pair from (379212872629504,1086) to (w,−31693). This tests the helper contract only. It does not assume a particular string produces that internal state.

The flag and register roles are inferred from the consumers. The fallback edge distinguishes the core path even with identical constants. No claim of different final floating-point values, unique table ownership, absence of other consumers, target Cargo version or complete build follows. A separate live edge to vendor-specific code would be needed for dependency credit. No gate or registry change.

## Offline replay

Used Python 3.12.14, pyelftools 0.33, Capstone 5.0.7 x86-64 Intel syntax and preinstalled rustc +1.95.0. The verifier compiles the std, non-compact vendor rlib and probe directly in a temporary work directory. Only the host probe runs. The target is read as data.

```sh
p=research/work-items/RE-002-node115-local23-minimal-lexical-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Controls run after digest checks. Inverting JE to JNE in a private instruction copy fails the retry check. Moving the resolved table addend forward one row gives 9,972 differing bytes starting at offset zero.

# RE-005: unwind records of the 192 serialization codecs in node #115

- Component: `serialization` (issue #3929). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is parsed, never run.
- Question: the identity gate needs each function's unwind record (`.eh_frame` FDE, CIE, personality,
  `.gcc_except_table` entry) as well as its code. The bulk
  [RE-002 unwind comparison](../RE-002-node115-unwind-comparison/README.md) bound only 44 of the 192 counted
  serialization codecs, because it did not build most serialization harness packets. Which of the 192 have the
  #115 record?
- Claim status: observation from rebuilt objects. No window, gate or denominator changes.

## Method

1. [collect.py](collect.py) runs the own `rebuild.py` of each of the 73 harness packets in
   [packets.txt](packets.txt) under [hook.py](hook.py), which saves every relocatable ELF object (and every ELF
   member of an ar archive) that the rebuild reads. The packets compile with rustc 1.95.0 as their READMEs say.
   68 packets gave objects; 5 gave none (two relocation-placement packets with no compiler step, and
   `signed-rows`, `upstream-seq-varint`, `vec-u8-decode-narrowing`).
2. [unwind.py](unwind.py) takes every codec of the
   [codec-closure inventory](../RE-005-node115-serialization-codec-closure/README.md) (owner `serialization`) and
   every captured function of the same size whose code equals the #115 body outside relocation fields
   (`same_code` and `relaxed` of [tools/unwind_compare_115.py](../../../tools/unwind_compare_115.py)). Each
   candidate record is compared with the #115 record by that tool's `differences()` and `cause()`. A codec is
   `equal` when any candidate is equal, else `padding` when any candidate differs only by the four `DW_CFA_nop`
   bytes that the last FDE of an object gets, else it takes the first candidate's result.
3. `unwind.py --write` stores the chosen compiled record of each codec in [records.json](records.json) and one row
   per codec in [results.tsv](results.tsv) (result, harness packet, object hash, symbol).
   `unwind.py --check` needs no compiler: it re-compares records.json with #115 and requires results.tsv.
   Control: a one-bit change to the #115 call frame program of `0x16087a0` is detected.
4. [bulk.py](bulk.py) compares the results with RE-002's for the codecs both cover.

All output is in [offline.log](offline.log).

## Result

| Result | Codecs | Code bytes |
| --- | ---: | ---: |
| **equal** | **157** | **79,011** |
| equal except end-of-object padding | 21 | 11,798 |
| call-site ranges differ (same landing pads) | 11 | 6,897 |
| no captured function has the code | 3 | 3,723 |
| total | 192 | 101,429 |

- 148 of the 192 had no RE-002 result; here 120 of them are equal and 17 differ only by padding.
- Of the 44 with an RE-002 result, 41 agree. The other three differ only between `equal` and `padding`
  (`0x2cd7ca0` and `0x5821430` equal here, `0x5821940` equal in RE-002): which FDE is last in its object
  depends on the harness, not on the record.
- No codec differs in the call frame program, CIE or personality beyond padding.
- `call-site-ranges`: `0x232be90 0x232c140 0x232c3c0 0x232c5f0 0x232c8a0 0x232cb60 0x232cd90 0x232cfe0
  0x232d270 0x232d520 0x58253f0`, ten of them from the
  [vec-encode placement build](../RE-005-node115-bincode-fork-vec-encode-reloc-placements/README.md) and
  `0x232c140` from `RE-005-i3907-serialization-drop-and-vec-decode-wave1`. Three of them (`0x232be90`,
  `0x232c5f0`, `0x232d270`) are among RE-002's 13. RE-002 traces this kind to the codegen-unit split (whether
  a callee is known not to unwind), so a candidate needs a different unit layout, not different source.
- `no-candidate`: `0x2cdc130` (1,697 B) and `0x59d5ea0` (1,654 B), whose windows come from relocation and
  call-binding packets without a compiler step of their own, and `0x58235d0` (372 B,
  `RE-005-node115-resolve-serialization-58235d0-proof`).

## Open for the gate

- 21 padding rows: equal records in the wrong position in their object. A harness that puts each of them last
  or not last as #115 does would close them; whether "padding" counts as equal is a gate decision.
- 11 call-site-range rows and 3 codecs without a compiled candidate.

Reproduce: `python3 -B research/work-items/RE-005-node115-serialization-unwind-records/unwind.py --check`
(seconds). Full rebuild: `collect.py OUTDIR` (about 25 min), then `unwind.py --write OUTDIR/*`.

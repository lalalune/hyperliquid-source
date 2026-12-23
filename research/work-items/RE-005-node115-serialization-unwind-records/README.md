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

1. [collect.py](collect.py) runs the packet scripts named in [packets.txt](packets.txt) (76 lines: the
   `rebuild.py` of 73 harness packets, plus `split.py` of header-pair, `replay.py` of header-inline-address and
   `build.sh` of resolve-serialization-58235d0-proof) under [hook.py](hook.py), which saves every relocatable
   ELF object (and every ELF member of an ar archive) that the script reads; for `build.sh` the `.o` files it
   writes under `work/` are copied. The packets compile with rustc 1.95.0 as their READMEs say. 71 lines gave
   objects; 5 gave none (two relocation-placement packets with no compiler step, and `signed-rows`,
   `upstream-seq-varint`, `vec-u8-decode-narrowing`).
2. [unwind.py](unwind.py) takes every codec of the
   [codec-closure inventory](../RE-005-node115-serialization-codec-closure/README.md) (owner `serialization`) and
   every captured function of the same size whose code equals the #115 body outside relocation fields
   (`same_code` and `relaxed` of [tools/unwind_compare_115.py](../../../tools/unwind_compare_115.py)). Each
   candidate record is compared with the #115 record by that tool's `differences()` and `cause()`. A codec is
   `equal` when any candidate is equal, else `padding` when any candidate differs only by the four `DW_CFA_nop`
   bytes that the last FDE of an object can get (it is padded to 8 bytes, the others to 4), else it takes the
   first candidate's result.
3. `unwind.py --write` stores the chosen compiled record of each codec in [records.json](records.json) and one row
   per codec in [results.tsv](results.tsv) (result, harness packet, object hash, symbol).
   `unwind.py --check` needs no compiler: it re-compares records.json with #115 and requires results.tsv.
   Control: a one-bit change to the #115 call frame program of `0x16087a0` is detected.
4. [bulk.py](bulk.py) compares the results with RE-002's for the codecs both cover.
5. [variant.py](variant.py) rebuilds a harness with one source file replaced by a file in [variants/](variants/),
   so that a padding codec is no longer the only instance at the end of its object, and with --write stores the
   records that are then equal (results.tsv harness column `RE-005-node115-serialization-unwind-records@variant.py:<name>`).
   One variant: `encode-to-vec-val` copies `RE-005-i3929-serialization-encode-to-vec-and-u8x20` and adds a third
   type `Opaque3` (same encode body, own panic message) with an `encode_to_vec_val::<&Opaque3>` instance. Both
   compiled `encode_to_vec_val` instances are then FDE 22 and 23 of 24, and both records equal #115 for the five
   327-byte copies `0x232bc10 0x5822f70 0x58230c0 0x5823480 0x58241f0` (the last FDE happens to end 8-aligned with no
   extra nop). The added type changes only the harness, not the codec source.
   Seven more variants (mode `hook`) add one function `tail_probe(a: Box<u64>) -> u64` (or `tail_probe(a: u64)`) before `fn main` of one harness
   source file and keep it alive from main; nothing else in the file changes. The object then has one more FDE and
   the codec record equals #115: `0x2702610` (block-record-writers, records.rs, FDE 18 of 19), `0x2ceaf00`
   (codec-wave5, abci_greeting.rs, 8 of 10), `0x2e3c2e0` (qc-inline-votes, qc.rs, 8 of 10), `0x4e05f10`
   (shared-blob, shared.rs, 13 of 14), `0x582b520` (greeting-hash, greeting.rs, 13 of 15), and with the u64 probe
   `0x27073e0` (client-specialization, client.rs, 14 of 15) and `0x4fbad90` (client-owners, client.rs, 14 of 15). Where
   the codec stays last (0x2702610, 0x27073e0, 0x4fbad90) the extra FDE moves its end to an 8-aligned offset, so
   no nop is added. Mode `inplace` (for packets whose script checks registry evidence paths, which fail in the
   mirror) gives three more: `0x2a01300` (vec-writer-twins, the u64 probe inside `mod entry` of chunks.rs, FDE 5 of
   6), `0x2cd9710` (u8x2048-inline-usize-pair-decode, the u64 probe inside `mod msg` of main.rs: the codec was
   alone in its codegen unit and is now FDE 0 of 2) and `0x5821940` (evmkvs-decode-from-slice, a second instance
   `decode_from_slice::<u64, Configuration>` in main, FDE 7 of 8). Four more: `0x4fb65f0` (block-record-writers: the same records.rs variant also instantiates
   `Record<usize, usize>` in `uses::all`, FDE 8 of 11), `0x5b56660` (signed-bundle) and `0x282daa0` (proof-block),
   each with the Box probe inside `mod consensus::client_block` (FDE 7 of 9 and 8 of 10), and `0x2cdc130`
   (header-inline-address: its node.rs is generated, so the variant is a copy of `replay.py` whose `concrete()`
   adds the u64 probe inside `impl BlockHeader` and a reference from `roots()`, FDE 5 of 6). Probes that did
   not help (other files, an appended pub fn, other probe shapes or instances) are not kept.

All output is in [offline.log](offline.log).

## Result

| Result | Codecs | Code bytes |
| --- | ---: | ---: |
| **equal** | **178** | **93,325** |
| equal except end-of-object padding | 3 | 1,207 |
| call-site ranges differ (same landing pads) | 11 | 6,897 |
| total | 192 | 101,429 |

Every codec has at least one compiled candidate with its code.

- 148 of the 192 had no RE-002 result; here 139 of them are equal, 1 differs only by padding and 8 in
  call-site ranges.
- Of the 44 with an RE-002 result, 41 agree. The other three differ only between `equal` and `padding`
  (`0x2cd7ca0`, `0x2cd9710` and `0x5821430` equal here, padding in RE-002): which FDE is last in its object
  depends on the harness, not on the record.
- No codec differs in the call frame program, CIE or personality beyond padding.
- `call-site-ranges`: `0x232be90 0x232c140 0x232c3c0 0x232c5f0 0x232c8a0 0x232cb60 0x232cd90 0x232cfe0
  0x232d270 0x232d520 0x58253f0`, ten of them from the
  [vec-encode placement build](../RE-005-node115-bincode-fork-vec-encode-reloc-placements/README.md) and
  `0x232c140` from `RE-005-i3907-serialization-drop-and-vec-decode-wave1`. Three of them (`0x232be90`,
  `0x232c5f0`, `0x232d270`) are among RE-002's 13. RE-002 traces this kind to the codegen-unit split (whether
  a callee is known not to unwind), so a candidate needs a different unit layout, not different source.
- The two header readers come from header-pair `split.py` (`0x59d5ea0`, equal) and header-inline-address
  `replay.py` (`0x2cdc130`, padding); `0x58235d0` (equal) comes from the `build.sh` of its proof packet.

## Open for the gate

- 3 padding rows (22 before the variants): `0x232bd60`, `0x26e5710`, `0x5aaa460`,: equal records in the wrong position in their
  object. [padding.py](padding.py) (table in [padding.tsv](padding.tsv)) shows the direction for all 3: the compiled program is the #115 program plus four
  `DW_CFA_nop` bytes and every other field is equal, so each codec was the last FDE of its harness object. In
  node #115 none of the 3 is last in its object: between 1,519 and 13,970 FDEs of the same object follow it (counted
  up to the next #115 FDE that has the end-of-object padding). Observation: the padding is a property of where
  the harness object ends, not of the record. [lastfde.py](lastfde.py) is a toolchain control for that mechanism:
  with the installed rustc 1.95.0 one function compiled alone and compiled followed by a second function has equal
  code and equal unwind fields except the program, which is exactly four `DW_CFA_nop` bytes longer when its FDE is
  last; in both objects every FDE but the last ends 4-aligned in `.eh_frame` and the last ends 8-aligned. The
  control shows the rule. [position.py](position.py) shows it holds in the 3 harness rows: in the 2 objects that
  collect.py rebuilt (same SHA-256 prefixes as results.tsv), the FDE of each padding codec is the last FDE of its
  object and the only padded one ([positions.tsv](positions.tsv)). For these 3, a variant harness with a later
  function in the same object, which would show the records equal directly (as variant.py does for 19), was
  not found: in codec-wave4 the tuple decoder is alone in its codegen unit and neither a probe in any source file
  nor a second tuple instance joined it; vec-u8-decode-232bd60 did not respond to probes in its two files. Whether such rows count as equal stays a gate decision.
- 11 call-site-range rows.

Reproduce: `python3 -B research/work-items/RE-005-node115-serialization-unwind-records/unwind.py --check`
(seconds), `padding.py` for the padding direction (seconds) `lastfde.py` for the toolchain control (seconds, runs rustc) and `position.py --check` (from positions.tsv; `position.py --write OUTDIR/*` after collect.py). Variants: `variant.py OUTDIR` (about 10 min, rebuilds 19 harness variants; `--write` stores the equal records). Full rebuild: `collect.py OUTDIR` (about 25 min), then `unwind.py --write OUTDIR/*`.

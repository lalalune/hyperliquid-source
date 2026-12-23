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
   not help (other files, an appended pub fn, other probe shapes or instances) are not kept. The last three:
   `0x232bd60` (vec-u8-decode-232bd60, a second instance `decode_vec_with::<u16, Dec>` in main, FDE 0 of 2) and
   `0x26e5710` and `0x5aaa460` (codec-wave4, one compiled decoder for both: a second tuple instance
   `<(NodeIp, u64) as Decode>::decode` in peer_entry.rs joins the decoder's codegen unit, FDE 0 of 2).
6. Call-site variants. Eleven codecs had equal code, CFA program, CIE and landing pads, but a different
   `.gcc_except_table` call-site table. Observation: for the ten `decode_vec_with` instances #115 has one more
   leading entry `(0, n, no landing pad)`, which LLVM emits only when a call in that range may unwind; the call there
   is `<u64 as Decode>::decode` (`0x2cd7ac0`), which calls its own slow path (`varint_decode_u64_slow`, `0x58225c0`)
   through the GOT. The harnesses used a stand-in fixed-width `u64::decode` in the same codegen unit, which LLVM
   proves nounwind, so the entry was dropped. For `0x58253f0` (`<Vec<T> as Decode>::decode`) #115 covers the element
   call (`0x542efe0`, signature triple, which calls further code) and `grow_one` with one range, while its leading
   `u64::decode` call (`0x5821250`, same region) has no entry; the harness element stand-in was nounwind. Three
   `templates` variants change only these callees, never the codec source:
   `vec-decode-varint` (RE-005-i3929-serialization-vec-decode, [variants/vec-decode-bincode_fork.rs](variants/vec-decode-bincode_fork.rs)):
   the bincode-fork varint `u64::decode` with its cold slow path, in its own `mod varint` (so in its own codegen
   unit); nine records equal (`0x232be90 0x232c3c0 0x232c5f0 0x232c8a0 0x232cb60 0x232cd90 0x232cfe0
   0x232d270 0x232d520`). `drop-and-vec-decode-wave1-varint` (that packet builds `0x232c140` with one codegen unit,
   so a module does not separate it, [variants/drop-and-vec-decode-wave1-bincode_fork.rs](variants/drop-and-vec-decode-wave1-bincode_fork.rs)):
   the same varint decoder with the slow path taking `&mut dyn Reader`, which cannot be proved nounwind, and the
   packet's own unit test rewritten for varint input; `0x232c140` equal. `vec-decode-elem-unwind`
   ([variants/vec-decode-types_crate.rs](variants/vec-decode-types_crate.rs)): the element stand-in
   `T72A8Dir::decode` calls a never-inlined `check_triple` that can panic, `u64::decode` unchanged; `0x58253f0` equal.
   Inference: these are harness devices for the callee's unwind property, not claims about the callees' source
   (the compiled `u64::decode` is 191 B against 229 B at `0x2cd7ac0`). Mode `templates now collects `app*.o` of
   every cargo profile directory.

All output is in [offline.log](offline.log).

## Result

| Result | Codecs | Code bytes |
| --- | ---: | ---: |
| **equal** | **192** | **101,429** |
| equal except end-of-object padding | 0 | 0 |
| call-site ranges differ (same landing pads) | 0 | 0 |
| total | 192 | 101,429 |

Every codec has at least one compiled candidate with its code.

- 148 of the 192 had no RE-002 result; here all 148 are equal (before the call-site variants below, 140 were
  equal and 8 differed in call-site ranges).
- Of the 44 with an RE-002 result, 36 agree. Five differ only between `equal` and `padding` (`0x26e5710`, `0x2cd7ca0`, `0x2cd9710`, `0x5821430` and `0x5aaa460` equal here, padding in RE-002): which FDE is last in its object
  depends on the harness, not on the record. Three (`0x232be90`, `0x232c5f0`, `0x232d270`) are call-site-ranges in
  RE-002 and equal here with the call-site variants.
- No codec differs in the call frame program, CIE or personality beyond padding.
- Before the call-site variants, `call-site-ranges`: `0x232be90 0x232c140 0x232c3c0 0x232c5f0 0x232c8a0 0x232cb60 0x232cd90 0x232cfe0
  0x232d270 0x232d520 0x58253f0`, ten of them from the
  [vec-encode placement build](../RE-005-node115-bincode-fork-vec-encode-reloc-placements/README.md) and
  `0x232c140` from `RE-005-i3907-serialization-drop-and-vec-decode-wave1`. Three of them (`0x232be90`,
  `0x232c5f0`, `0x232d270`) are among RE-002's 13. RE-002 traces this kind to the codegen-unit split (whether
  a callee is known not to unwind); method step 6 gives the callee that unit property and closes all eleven.
- The two header readers come from header-pair `split.py` (`0x59d5ea0`, equal) and header-inline-address
  `replay.py` (`0x2cdc130`, padding there, equal with its variant); `0x58235d0` (equal) comes from the `build.sh` of its proof packet.

## Open for the gate

- Padding rows: none left. Before the variants 22 codecs differed from #115 only by four extra `DW_CFA_nop`
  bytes on the compiled side. [lastfde.py](lastfde.py) is a toolchain control for the mechanism: with rustc 1.95.0
  every FDE but the last of an object ends 4-aligned in `.eh_frame` and the last ends 8-aligned, so a function
  whose FDE is last can get four more nop bytes. [position.py](position.py) showed that each of the 22 compiled FDEs
  was the last and only padded FDE of its harness object, while #115 has later FDEs in the same object for all 22
  ([padding.py](padding.py)). [variant.py](variant.py) rebuilt 19 harness variants with one more function in the
  codec's object; all 22 records are then equal to #115 field for field (range, program, CIE, personality, LSDA,
  call sites). The variants change only harness code around the codecs, never the codec source; padding.tsv and
  positions.tsv are now empty and padding.py / position.py remain as checks.
- Call-site-range rows: none left (see Call-site variants). The unwind part of the identity gate is met for
  the 192 codecs: every record equals #115 field for field. The gate itself still needs its full-scope review.

Reproduce: `python3 -B research/work-items/RE-005-node115-serialization-unwind-records/unwind.py --check`
(seconds), `padding.py` for the padding direction (seconds) `lastfde.py` for the toolchain control (seconds, runs rustc) and `position.py --check` (from positions.tsv; `position.py --write OUTDIR/*` after collect.py). Variants: `variant.py OUTDIR` (about 10 min, rebuilds 19 harness variants; `--write` stores the equal records). Full rebuild: `collect.py OUTDIR` (about 25 min), then `unwind.py --write OUTDIR/*`.

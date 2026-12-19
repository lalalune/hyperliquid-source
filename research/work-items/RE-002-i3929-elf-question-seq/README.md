# RE-002 #3929 · Recover the 120-byte bucket reader via 0x647e478

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RR04, foundation allocation. Dependency windows only. Repository baseline
e52b2b292c. No captured program ran. Addresses are ELF VAs, ends exclusive.

## Evidence

The [p16 report](../RE-002-node115-vendored-p16-alt-instances/) left
0x3fc5570 open with a User-key hypothesis. The
[sequenced-map table](../RE-002-i3929-elf-sequenced-map/) at 0x647e478
identified the sequence expectation. What does the reader clean up?

* The calls at 0x3eecfa7 and 0x40deec8 enter 0x3fc5570. At +198 the
  reader reaches 0x4700820. From there the calls at 0x47008c8 and
  0x3f6f4f0 go through 0x3f6f340 to 0x3feea40. This last FDE references
  0x647d650 four times. Its RELATIVE points at 0x7c4a28, paired with
  length 35. Both words agree with the compiler record used four times
  by a deserialize_struct section. The bytes spell
  `struct QuestionSpec with 5 elements`.
* Two cleanup paths in 0x4700820 reach 0x3d94d60. The outer reader,
  its result destructor and its vector destructor each reach that
  same destination twice. The compiler symbol names QuestionSpec.
  The model's two Strings, one word and two distinct BTreeSets give
  a 104-byte value. With the stored hash and a word key, the bucket
  occupies 120 bytes. This explains the LEA at 0x3fc57b6 and the IMUL
  at 0x3fc57cc. A 20-byte User key plus that value and the stored
  hash would exceed the observed stride.
* The [exchange question probe](../RE-010-i3919-exchange-question-drop/)
  compared an equivalent drop at 0x3d11a40 and left the other copies
  outside its registration. Here 0x3d94d60 is selected by the actual
  reader edges and a separate compiler section. Its dying_next at
  0x390d330 and both calls to 0x392f8e0 match the complete 834- and
  730-byte tree helpers outside compiler fields. Their unwind checks
  agree. Neither those helpers, the already registered vector cleanup
  at 0x3f2e8e0 nor the other drop copies are submitted here.

## Implementation and comparison

The [context](context.rs) adds three related sequence fields to the
[RE-010 harness](../RE-010-alt-trading-state-json-decoders/harness/).
It retains the outcome iterator and a separate settled outcome reader.
The enclosing record is a probe. Its exact layout, key names and order
are not recovered. The question type inference rests on the observed
string, access path, stride and drop graph. The result is consistent
with a word key but does not prove the key's nominal type.

| Complete FDE | Raw equality | Fields | Equality outside fields |
| --- | ---: | ---: | ---: |
| [0x3fc5570,0x3fc5922) | 816/946 | 33 | 814/814 |
| [0x3f32140,0x3f322d8) | 354/408 | 14 | 352/352 |
| [0x3d94d60,0x3d94e35) | 185/213 | 7 | 185/185 |

[Records](records.json) give unplaced [object bytes](body.bin), hashes,
FDE positions, all four-byte PC32, GOTPCREL and PLT32 fields and observed
destinations. The [log](offline.log) includes raw calls, source sections,
mismatch lengths, resolved addresses and data comparisons. All three
unwind comparisons agree. The two incomplete internal callees are
peek_error 0x3ef1a90 (102 target, 207 probe) and visit_seq 0x4700820
(1,082 target, 2,594 probe). The deeper 0x3feea40 is 6,673 bytes
against 7,319 in the build. Pair decoding and insertion semantics
remain open. The deallocator GOT slot resolves to 0x635de30 and the
unwind PLT entry selects dynamic symbol 6. Neither runtime is rebuilt.

The gaps above refer to this compiler run. Independent linked comparisons
already cover [both readers' peek_error](../RE-002-node115-json-reader-error-copies-link/),
[hash](../RE-002-node115-indexmap-hash-calls-link/) and
[insert_full](../RE-002-node115-indexmap-insert-cleanup-link/).
Compare the complete target FDEs at 0x1d75420, 0x3ef1a90, 0x47172c0 and
0x3ecdeb0 with the respective linked-code.bin slices at decimal offsets
607, 1126, 363 and 4741. All 102, 102, 371 and 1,363 bytes agree after
placement. The visitor calls the last two helpers at 0x4700995 and
0x47009b8. The present build inlines that path.

Six RELRO records compare over 144 bytes and six slots. The
expectation vtable at 0x647e478 chooses 0x46dd930 and its 15-byte
literal at 0x7de6ec. Reader fields +726, +739 and +752 select
0x647dd08 and 0x647de00. The reader and result cleanup share hashbrown
raw/mod.rs Locations 0x647a820 and 0x647a910, lines 2489 and 169.
D rows include historical compared lengths. The new 16-byte question
description at 0x647d650 had zero previously compared bytes. The
vtable and other records overlap earlier evidence. No data window,
first-party credit or acceptance gate is requested.

## Controls and replay

At 0x3fc9530 the complete length also equals 946, but the only four
differences outside fields are 112 instead of 120 at offsets 585, 607,
888 and 918. The isolated two-type [settled probe](../RE-002-i3929-elf-settled-seq/)
gave a 792-byte question reader. A smaller enclosing context gave
882 bytes with an outlined ErrorCode drop. Without the hashbrown prefix
remap the path comparison at +767 failed. The checker rejects truncated
extents, flipped instructions, a changed data word, a missing slot,
a shifted addend and the adjacent string.

Linux x86-64, Python 3.12.3, Capstone 5.0.7 and Rust 1.95.0. Release
ThinLTO, O3, overflow checks, second feature, four codegen units for
the model library. The [build](build.sh) selects vendored serde_json
1.0.152, indexmap 2.7.1 and hashbrown 0.15.2 in scratch space.
The checker adapts the settled probe. Run from repository root.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-question-seq
for d in question-a question-b; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "work/$d" --check >"work/$d.log"
    cmp "$p/offline.log" "work/$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next test whether sharing both operations between callers preserves
the two outlined calls inside 0x4700820.

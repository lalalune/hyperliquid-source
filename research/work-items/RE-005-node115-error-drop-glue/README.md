# RE-005 · #3912 · Error drop glue 0x36dae30 and nested drop 0x36dfe60

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and an independent Rust layout model only.

0x36dae30..0x36db17a (842 B) drops the error value of the signer recovery
collector 0x3713300 (its PLT32 at +0x205, see RE-010-i3912-recovery-collector-match).
It calls 0x36db3e0 (std io::Error drop) and 0x36dfe60..0x36dff42 (226 B), the drop of
a nested 38-variant enum, called `T` here. Both are complete #115 FDEs.

**Result: both functions match the candidate's rustc drop glue byte-for-byte outside
relocation fields** (Error 778/778 non-relocation bytes, 16 relocations; T 210/210,
4 relocations). Every relocation destination, all 225 jump-table entries, the CFI rows
and the LSDA bytes are equal. Two windows are newly registered:
`node115-aw-error-drop-36dae30` (842 B) and `node115-aw-error-drop-36dfe60` (226 B).
Neither extent was registered before this packet.

## Observations ([offline.log](offline.log), from [check.py](check.py))

* Outer u16 tag at +0x0: of tags 0..417 only 22 drop anything; 395 values reach the plain return.
  The decoded tag map, the nested tables 0x79bd28 (tag 192, 7 entries) and 0x79bc98
  (tag 352, 36 entries) and the T `bt` mask 0x1fff3fffff are printed in offline.log.
* Deallocation is always the GOT slot 0x64df4a0 (`_rjem_sdallocx` in the candidate) with
  jemalloc flags from `tzcnt` of the alignment; landing pads end in `_Unwind_Resume` PLT 0x63f0a50.

## Inferences (what the matching model establishes, and what it does not)

The model in [gen.py](gen.py) / [candidate/src/tags.rs](candidate/src/tags.rs) reproduces the
layouts and drop code; its names are placeholders and non-dropping payloads are fillers that only
force the observed tagged layouts. It shows that these payload types are consistent with #115:

* tags 126, 137: anyhow 1.0.105 `Error`; 192: rmp_serde 1.3.0 `decode::Error`; 193: rmp_serde `encode::Error`;
  194: serde_json 1.0.154 `Error`; 0x36db3e0 is the std io::Error drop.
* 12 tags hold a `String` at +0x8, 215/216 a String after one word, 261 `(String, Vec<16-byte, align<=8>)`.
* Tags 61, 200, 392 and T tag 23 hold a String-carrying enum with three dataless variants and the String
  variant at index 2 (`{U0, U1, A(String), U3}`). This exact shape is required: `Option<String>`,
  `Option<Option<String>>`, `Cow<str>` and other index/count combinations change the code (local probes,
  not retained as evidence).
* Tag 352 holds a word and a u8-tagged 37-variant enum; its variant 34 is a struct
  `{ Option<String>, Option<X> }` plus two words with `X { X0([u64; 2]), X1(Box<str>) }`;
  its variants 3 and 15 hold `T` (directly or inside a 14-variant enum with a Box<dyn Error> variant).
* T tag 22 is `Option<bytes::Bytes>` from bytes 1.11.1 (1.12.2 passes the data word by value).
* The global allocator must live in a different codegen unit from the drop glue. With it in the same CGU
  the cleanup dealloc is not inlined into the landing pads (an earlier version of this packet stopped at
  802 B for that reason). That earlier negative result (802 B / 225 instructions against 842 B / 235, 164/198 normalized instructions equal, per-tag observations) is kept in [earlier-negative-result.md](earlier-negative-result.md) with its raw log [offline-earlier.log](offline-earlier.log). [tests/test_action_wire_error_drop_glue_115.py](../../../tests/test_action_wire_error_drop_glue_115.py) checks bodies.bin against the ELF outside the records.json relocations without a compiler.

## Unknowns

* The real names of the enums and variants, and the payloads of the 395 non-dropping tags.
* Which crates define T, the tag-352 enum and the String-carrying slot type.
* The callee 0x36db3e0 (206 B) is not claimed here.

```sh
python3 research/work-items/RE-005-node115-error-drop-glue/check.py          # proof + offline.log content
python3 research/work-items/RE-005-node115-error-drop-glue/check.py --write  # regenerate records.json/bodies.bin
```

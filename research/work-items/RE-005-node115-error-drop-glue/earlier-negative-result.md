Earlier negative result of this packet, kept as the audit of 2026-12-17 asked. This is the README as it stood at
commit a03d8fa715, before 97b5ba2d7d replaced the 802 B candidate with the matching 842 B one. The check.py and candidate
it refers to are those of that commit. Verbatim below this line.

# RE-005 · #3912 · Error drop glue at 0x36dae30 (partial)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and an independent Rust layout model only. **Partial: this packet
localizes the drop glue and narrows its payload types; it does not match it.**
No byte window is registered.

0x36dae30..0x36db17a (842 B, one FDE) is the drop glue called by the signer
recovery collector 0x3713300 for its error value (PLT32 at collector +0x205, see
RE-010-i3912-recovery-collector-match). It calls 0x36db3e0 (io::Error drop) and
0x36dfe60 (226 B, drop of a nested 38-variant enum, called "T" here).

## Observations ([offline.log](offline.log), produced by [check.py](check.py))

* The outer tag is a u16 at +0x0 (`movzwl (%rdi)`). Decoding the compare tree and the
  jump tables 0x79b9c0 / 0x79bc30 for every tag 0..417 shows that only 22 tags drop
  anything; 395 tag values (including the out-of-range 418) reach the plain return 0x36dafea.
* Per-block actions (from the disassembly):
  * 126, 137: `*(e+8)` is a pointer whose first word is a vtable; tail call of vtable[0].
  * 62, 82, 104, 134, 135, 189, 199, 240, 263, 265, 367, 381: cap +0x8, ptr +0x10, dealloc.
  * 61, 200, 392: same, but skipped when cap is negative (`test; js; jne`).
  * 215, 216: cap +0x10, ptr +0x18.
  * 261: cap/ptr +0x8/+0x10, then cap +0x20 / ptr +0x28 freed with size `cap << 4`, flags 0.
  * 192: u8 tag at +0x8, 7-entry table 0x79bd28: 0-1 -> io::Error drop of `*(e+0x10)`; 5-6 -> cap/ptr +0x10/+0x18; 2-4 and out-of-range: nothing.
  * 193: niche word at +0x8 with base 0x8000000000000000 (materialized as 0x8000000000000002 - 2); niche value 0 -> io::Error at +0x18; 1-3 nothing; dataful -> cap/ptr +0x8/+0x10.
  * 194: Box at +0x8, size 0x28: tag 1 -> io::Error drop, tag 0 -> ptr/len +0x8/+0x10.
  * 352: u8 tag at +0x10, 36-entry table 0x79bc98, out-of-range -> Box<dyn> at +0x18/+0x20.
* T drop 0x36dfe60: u64 tag at +0x0, `bt` mask 0x1fff3fffff: tag 22 calls `vtable(+0x8)[4](&data(+0x20), ptr(+0x10), len(+0x18))` when the vtable is non-null; tag 23 is the `test; js; je` string pattern; tags above 0x24 drop a Box<dyn> at +0x8/+0x10.
* Every dealloc is a GOT call (0x64df4a0) with `edx` flags computed by `tzcnt` of the alignment, the inlined tikv-jemallocator `sdallocx` path.

## Inferences (tested only by the layout model below)

* 192 = rmp_serde 1.3 `decode::Error` (two io::Error variants, three plain, two String),
  193 = rmp_serde `encode::Error` (ValueWriteError, UnknownLength, InvalidDataModel, DepthLimitExceeded, Syntax(String)),
  194 = serde_json `Error`, 126/137 = anyhow `Error`, 0x36db3e0 = std io::Error drop by value.
* T tag 22 is `Option<bytes::Bytes>` from bytes <= 1.11 (bytes 1.12.2 passes the data word by value, not `&mut data`).
* The `test; js` string slot (61, 200, 392 and T 23) behaves like an enum with a String dataful variant first and two unit variants;
  `Option<String>`, `Option<Option<String>>` and `Cow<str>` gave different checks in local probes (not retained as evidence).
* Variant 352 holds an 8-byte word and a u8-tagged 37-variant enum whose variant 34 is reproduced by a struct
  `{ Option<String>, Option<X> }` plus two words, with `X { X0(u64), X1(Box<str>) }`.

## Candidate model

[gen.py](gen.py) writes [candidate/src/tags.rs](candidate/src/tags.rs); [candidate](candidate) builds with
cargo +1.95.0, opt-level 3, ThinLTO, 16 CGUs and tikv-jemallocator 0.6.0. Names are placeholders.

| Function | Target | Candidate | Equal normalized instructions |
| --- | ---: | ---: | --- |
| Error drop 0x36dae30 | 842 B / 235 ins | 802 B / 225 ins | 164 (relative jump targets), 198 (jump targets masked) |
| T drop 0x36dfe60 | 226 B / 74 ins | 195 B / 65 ins | 57 |

The remaining differences in offline.log are (a) unwind cleanup: the target inlines the Box<dyn> dealloc
into the landing pads, the candidate calls `<Box<T,A> as Drop>::drop`, which also swaps rbx/r14/r15;
(b) the hoisted 0x8000000000000002 base used at +0xfb and +0x23f in the target (candidate: plain
0x8000000000000000 and a `neg; jo` check for variant 34's Option<String>).

## Unknowns

* The real names, the payloads of the 395 non-dropping tags and the exact source types of 352, T, X and the string slot.
* Why the target inlines the cleanup dealloc and hoists the constant. Codegen-unit counts 1, 8 and 256 and a
  distinct trait object for T did not remove (a) in local probes (not retained as evidence).

```sh
python3 research/work-items/RE-005-node115-error-drop-glue/check.py
```

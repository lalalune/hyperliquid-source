# RE-004 #3913: how does FReferrerState write its pretty JSON?

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs, end exclusive.

One window: 0x273ab80..0x273b1f6 (1,654 B) equals an ordinary serde derive outside its 41 relocation
fields, and every field resolves to the object's own symbol. 1,494 bytes are equal before placement.

## Observations

- The three `serialize_entry` calls at +0x9c, +0x183 and +0x2c3 pass the key `stage` (0x5f6140) and one of
  three 40-byte rows at 0x643a8d0, 0x643a8f8 and 0x643a920. Each row holds the enum name `FReferrerState`
  (0x5f6132, 14 B), a variant name and its index: 0 needToTrade, 1 needToCreateCode, 2 ready.
- The value tag is the niche in the first word: 0x8000000000000000 selects index 0, ...01 index 1 and any
  other value index 2. Index 0 then writes key `data` and calls 0x2745bb0 on value+8. Index 2 writes `data`
  and calls 0x2745e10 on the pointers value+0, value+0x30 and value+0x18. Index 1 writes no `data`.
- The only direct caller is the sequence writer 0x252c440 at 0x252c82d. 0x2594b90 also serves the three
  arms of VaultRelationship at 0x28bb8a0.
- Panic locations 0x6433bb0, 0x643b6d0 and 0x643b6a0 are serde_json/src/ser.rs 664:42, 2022:9 and 2032:9.

## Model and result

`harness/src/main.rs` declares the enum with `#[serde(tag = "stage", content = "data")]` and variants
`NeedToTrade { required: Amount }`, `NeedToCreateCode` and `Ready { code: String, n_referrals: usize,
referral_states: Vec<Entry> }`. The enum name, keys, variant names and field names are #115 strings. The
variant shapes follow from the tag test, the operand offsets and the two content writers.

Two builds (rustc 1.95.0, serde 1.0.229, serde_json 1.0.152 with raw_value and unbounded_depth, opt-level 3,
overflow checks, ThinLTO, three codegen units, `z_vendor` path remap for serde_json) give the same body.
`census.py` requires the full FDE length and byte equality outside the relocation fields, decodes the
destination of each target field and compares what is there with the object: code, literals with their
length, the variant rows with their pointers, the three panic locations with file, line and column, and
the dynamic symbols. The unwind program is equal and there is no call-site table. No other node function
has this shape and both one-byte shifts fail.

The same objects also reproduce the two content writers 0x2745bb0 and 0x2745e10 from the derive.
RE-001-i3922-fees-referral-pretty-ser matched them with hand-written impls in two separate builds. Its
open question is answered in favour of one derive and one build. Their rows stay as they are.

Control: without the two `collect_str` users the string escaper has one caller and is inlined, and the
enum writer comes out at 1,454 B (`--features lone_escape`). An earlier model in
RE-004-node115-fee-referrer-state gave 1,326 B.

## Limits

- Five direct or second-level callees differ in this harness and get no credit: 0x2594b90 (322 B, object
  307 B; #115 loads the variant name before the separator is written), 0x231e050 (142/141), 0x24a5b60
  (227/226, a cross-crate call), 0x2590810 (258/275) and 0x259f500 (958/974, the Entry model is a stand-in).
- `Entry`, `Info`, `Vault`, `Shown` and the Vec users are build devices. The codegen-unit count is a
  reproducing condition, not a claim about the node's own partition.
- Rust source text, the element type of `referralStates` and the units of `required` stay unknown here.
  No gate changes.

## Reproduce

Linux x86-64, Python 3.12, pyelftools, binutils. From the repository root:

```sh
p=research/work-items/RE-004-fees-referrer-stage
bash $p/build.sh                                   # about two minutes, work/fees-referrer-stage
python3 -B $p/census.py | diff $p/offline.log -
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

`census.py --write`, `register.py` and `make catalogue` regenerate the packet and its row. `place.py` is the
comparison: it never edits object bytes to fit.

# RE-001 #3906 · chrono NaiveDate serde_json serialize (0x46f3a10)

Foundation part p07. Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations (#115)

- [0x46f3a10, 0x46f3b67), 343 bytes, is a complete .eh_frame FDE. Six direct callers:
  0x3c1bb8b, 0x45f5e0d, 0x45fa54d, 0x463607d, 0x463c67d, 0x466684a.
- rdi is stored at rsp+0x18, rsp+0x20 holds &rsp+0x18 and rsp+0x28 holds &rsp+0x20. The fmt::Argument
  points at rsp+0x28 with formatter 0x44dbf10 (registered as `<&&&NaiveDate as Debug>::fmt`: three loads, then
  a GOT jump to 0x1628bc0, registered as chrono 0.4.38 NaiveDate fmt). That is the chrono impl
  `serializer.collect_str(&FormatWrapped { inner: &self })` with `self: &NaiveDate`.
- rsi is `&mut serde_json::Serializer<&mut Vec<u8>>`: a quote byte is pushed on `*rsi` before and after the
  `core::fmt::write` call (GOT 0x64df6f0); growth goes through 0x43bd910 with edx=ecx=r8d=1. The Adapter error
  slot is at rsp+0x10; on a fmt error it calls `Error::io` (GOT 0x64e13c8) or
  `expect("there should be an error")` (0x7d9d47, 24 bytes). The slot is dropped through 0x46ec7e0
  (`drop_in_place::<io::Error>`, 27 callers) behind an inline `Option` test.

## Implementation and comparison

`harness/` builds chrono 0.4.38 (repository vendor copy, features serde+std) and serde_json 1.0.154 with
rustc 1.95.0, thin LTO, overflow checks, jemalloc and codegen-units = 1, and takes the address of
`<NaiveDate as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>>`. The module `other` holds
build devices, not claims about the node: users of the io::Error and serde_json::Error drops, a
`Box<dyn Error>` made from an io::Error (its vtable takes the drop address, so the drop is not
argument-promoted) and a `Vec<u64>::reserve` (so `do_reserve_and_handle` keeps its layout arguments). Without
them the body is 304 to 330 bytes, or collect_str stays out of line (negative results in offline.log).

| Range | Bytes | Raw equal | Outside relocation fields | Owner |
| --- | ---: | ---: | --- | --- |
| [0x46f3a10, 0x46f3b67) | 343 | 287 | equal (14 PC32/PLT32/GOTPCREL fields) | foundation / vendored-crates (chrono + serde_json) |

The owner table says `lead crate:serde_json` (library location). The code is a published-crate generic
(the chrono impl with serde_json collect_str inlined), so it carries the vendored-crates dependency tag and is
not first-party credit. Relocation fields are checked by role (census.py operand check); nothing is linked.
Unwind: tools/unwind_compare_115.py reports range, CFA, CIE, personality and LSDA equal (offline.log).
Callee bodies (formatter forwarder, io::Error drop, reserve) are not compared or credited here.

## Reproduce

```sh
p=research/work-items/RE-001-node115-foundation-p07-naivedate-collect-str
bash $p/build.sh "$TMPDIR/ndA"; bash $p/build.sh "$TMPDIR/ndV" v0
python3 -B $p/census.py --write "$TMPDIR/ndA/release/deps"
python3 -B $p/census.py --names "$TMPDIR/ndV/release/deps"
python3 -B $p/census.py --register
python3 -B $p/census.py --verify --rebuild "$TMPDIR/ndA/release/deps"
(cd $p && sha256sum -c MANIFEST.sha256)
```

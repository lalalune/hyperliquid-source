# RE-001 #3929 · Integer and floating-point vector pair at 0x531a970

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference dbd01714cd. Static ELF VAs. The S3 ledger left the owner empty.
Does this pair write an array of double-precision values, including
on the buffered fallback?

## Observations

[check.py](check.py) decodes the .text FDE at 0x1343fe8 spanning
[0x531a970, 0x531afed). It checks the call at 0x52b70f3 in 0x52b6e80
and those at 0x52e0c8b and 0x52e0d25 in 0x52e0b20. It also checks the
following evidence against the linked image.

* The immediate header is 0x92 at 0x531a9a7. The first element goes to
  0x53206b0. At 0x532077f the helper loads a full word through its input
  pointer and at 0x5320788 calls the unsigned writer 0x57cfd20.
* For the second element the loads at 0x531aabe and 0x531aac2 use +8
  and +16 for data and count. A shift by 32 at 0x531aac9 separates
  lengths that fit u32. The known-length path calls 0x57cee80, handles
  an optional peeked element, then advances by eight. The loop exits
  before a payload load when empty.
* The four marker stores at 0x531ab93, 0x531abe0, 0x531ad24 and 0x531ad69
  all write 0xcb. Each has a 64-bit bswap at 0x531abab, 0x531abf8,
  0x531ad46 and 0x531ad8d respectively. These are MessagePack float64
  encodings on both paths. The fallback requests 128 bytes at 0x531ac7c.
* The fallback compares the element count with u32::MAX at 0x531ada1
  before incrementing. The overflow branch at 0x531ada4 reaches 0x531af6c.
  It references Location 0x64a46c8, whose filename pointer relocates to
  0x43ec7e ending in rmp-serde/src/encode.rs, line 525 column 17.
  GOT 0x64df520 resolves to the addition overflow panic at 0x1681da0.

## Interpretation and comparison

The compiler symbol is serde_core's Serialize for (T0,T1). This belongs
to vendored-crates under the foundation allocation. [pair.rs](pair.rs)
uses a borrowed u64 key and an adapter collecting
an iterator over a borrowed Vec of f64. The L1Map probe comes from the
MIT token price and borrowed pair packets. It supplies a pair iterator.
Original key type, container identity and the meaning of the values
remain open.

The explicit collection adapter exposes the inner loop. With stock
rmp-serde 1.3.0 at import limit 300 the four-unit probe gave 1,716
bytes with a larger stack frame. [build.sh](build.sh) sets inline(always)
on UnknownLengthCompound::from in a disposable copy, preserving source
line numbers. At import limit 100, eight units gave 1,644 bytes and
three and four gave the match. These settings are probe choices.

Two builds reproduce [objects.bin](objects.bin). [records.json](records.json)
retains raw differences and all targets. 1,577/1,661 bytes agree raw.
All 1,561 outside the 17 PLT32, seven GOTPCREL and one PC32 fields agree.
Each is four bytes with addend -4. The checker verifies the CFI at 24
relative PCs and the 64 raw LSDA bytes at 0x3a3234. It rejects 1,726
controls, one bit flip per code and exception byte plus truncation.
The compiler filename differs in prefix and length. Separate Location
data, physical unwind, linked relocations and vtables receive no credit.
No vtable dispatch was observed. Five direct helpers match outside
their own operands. Array length differs in extent, 488 versus 291 bytes.
See [offline.log](offline.log). No helper, caller or identity gate credit.
Next resolve the key and series owner from both callers.

## Reproduce

Linux AMD64, rustc 1.95.0 (59807616e), ThinLTO, opt-level 3, four
codegen units and checked overflow. Locked offline RE-006 TWAP harness
dependencies. Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and GNU
readelf 2.42. The checker adapts the dated pair and unsigned pair
packets. Capture used --record. Registration uses --register followed
by make catalogue. Symbol hash suffixes are ignored on replay.
No execution of the target or compiler probe.

```sh
set -e
p=research/work-items/RE-001-node115-float-vector-pair
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/float-a work/float-b; do
    python3 -B "$p/check.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

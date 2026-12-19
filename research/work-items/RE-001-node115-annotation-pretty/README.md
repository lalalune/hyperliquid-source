# RE-001 #3929 — asset annotation pretty JSON at 0x51778e0

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting tree d99a5fc8e4. Which function emits TokenInfo's optional
annotation, and does the five-field model reproduce its complete FDE?

## Observations

[check.py](check.py) verifies these instructions against the target.
All addresses are ELF VAs.

* [TokenInfo](../RE-001-node115-token-info-pretty/) at 0x5a288f0 calls
  0x5aacd30 at 0x5a28b5d. That helper loads the ten bytes `annotation`
  at 0x93a361 and jumps at 0x5aacd44 to 0x50a11c0.
* The latter writes null for the absent case. At 0x50a1233 it calls
  0x51778e0 for the present case. A second caller, the pair collection
  at 0x5025eb0, calls the same body at 0x50262ad.
* The unassigned S3 row and decoded FDE both bound the writer at
  [0x51778e0, 0x5177daa). It increments the pretty formatter depth,
  opens a brace and handles an empty object specially. The tests below
  determine the count and which fields appear. The target passes one-byte
  keys to the callees, even where longer adjacent strings share the pool.

| Key | Key VA | Omission test on the record | Write path |
| --- | --- | --- | --- |
| l | 0x91e531 | words at +0x60, +0x64, +0x68 equal 0xf6401a, 0, 0 | 0x510d230 then 0x4fcd720 |
| c | 0x91e532 | length +0x10 is zero | 0x509b8a0 |
| d | 0x91e533 | length +0x28 is zero | 0x509b8a0 |
| n | 0x91e53f | +0x48 holds the high-bit-only niche | 0x5089110 |
| k | 0x91e540 | length +0x40 is zero | 0x509c6e0 |

## Inference and limits

I allocate this shared first-party body once to assets from the TokenInfo
edge. The [RE-004 model](../RE-004-node115-token-info-writers/) suggests
last update time (chrono 0.4.38 epoch), category, description, optional
display name and keywords. Only the short keys are observed here.
[replies.rs](replies.rs) adapts that MIT model with an explicit Serialize
implementation. A derived implementation in an earlier probe gave 1,226
bytes but ordered the epoch comparisons differently and had different
loop alignment. Comparing date, seconds and nanos explicitly gave 1,173.
Keeping chrono's equality and writing the nonempty count and field guards
explicitly recovered the target sequence.

## Comparison

Two builds agree on [objects.bin](objects.bin) and [records.json](records.json).
1,128/1,226 raw positions agree. All 1,122 bytes outside 26 four-byte
relocations agree. Each has addend −4. The checker validates nine PC32
references (five keys, unreachable text and three serde_json Locations),
twelve PLT32 calls to FDE starts and five GOT operands including imported
memcpy. The latter's dynamic symbol is checked, its runtime address is unknown.
Locations resolve to ser.rs at 664:42, 2022:9 and 2032:9. Placements use
#115 destinations. Sixteen decoded CFI rows agree with PCs made relative
and whitespace normalized. No function exception table on either side.
One low-bit change at every position and a one-byte truncation give 1,227
rejections. [offline.log](offline.log) also records the six helper comparisons.
String, optional String and reserve agree outside their own fields.
serialize_key (522/520), collect_str (306/316) and keywords (1,085/700)
remain open. No helper credit, full link, physical unwind identity,
transitive data closure or gate change. Next compare the two MessagePack
writers at 0x5177440 and 0x5177db0.

## Replay

From the repository root, Linux x86-64, rustc 1.95.0 (59807616e),
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and readelf 2.42.
[build.sh](build.sh) uses locked offline RE-006 TWAP dependencies,
ThinLTO, 16 CGUs, overflow checks and opt-level 3. As in the TokenInfo
probe, a scratch copy of serde_json 1.0.154 outlines serialize_key.
This is a probe setting. No target or probe execution. Initial capture
used --record followed by --register.

```sh
set -e
p=research/work-items/RE-001-node115-annotation-pretty
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/anno-a work/anno-b; do
    python3 -B "$p/check.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

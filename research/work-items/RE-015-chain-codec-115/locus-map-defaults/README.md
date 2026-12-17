# RE-015 #3909 Locus optional map slots and chain record

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0a884d6843c8072e7e8bc74c7aa87e70231dafd2.

## Reproduce

At this revision from the repository root on Linux x86-64 with binutils
2.42, Python 3.12, Capstone 5 and Rust 1.95.0

```sh
q=research/work-items/RE-015-chain-codec-115/locus-map-defaults
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

offline.log includes hashes, versions and selected ELF VA instructions
with original bytes. Both caller FDEs decode completely. Signed entries
7 and 15 and duplicate labels identify these direct calls on the
successful colon paths.

| Caller FDE range (end exclusive) | Table | uaR call and target | msc call and target |
| --- | --- | --- | --- |
| 0x1f7e100..0x1f82681 | 0x5d1c60 | 0x1f7ede9 → 0x2d96820 | 0x1f7ecb2 → 0x1ee2080 |
| 0x4112920..0x4116e5e | 0x7c17c4 | 0x41135e5 → 0x3c9ff30 | 0x41134e0 → 0x40c5220 |

The replay follows successful reader outputs at rsp+0x338 through the
split temporary slots, the optional arms from locus-map-required and
selected assembly moves. It subtracts the source displacement at each
0xba0 copy through 0x64df508. Symbolic indices 256..287 denote uaR,
288..351 msc and 352 the chain byte. Lower values are literal bytes.
Presence selects each branch. The intervening sibling reads must succeed
and leave retained slots intact. No helper execution is assumed.

The uaR default is four little-endian words (0,8,0,0) at +0x9f8. The
msc default starts at +0xa38 with its second word 8 and fifth word
loaded from 0x459098 (9a9999999999d93f, interpreted as f64 0.4).
Other bytes through +0xa72 inclusive are zero there. The last five
bytes at +0xa73..+0xa77 are copied from rsp+0x80..+0x84 even when
absent. Their default contents remain unresolved. No field meaning
or ownership is inferred from these bit patterns.

## Implementation and comparison

Previously successful maps only exposed the chain name and a standalone
chain store. Independent MIT Rust MapStep::project_record in
src/node115-chain-name-codec/src/locus.rs now combines +0xb9a with both
optional slots, leaving unspecified bytes alone. The probe calls
resume_checked on a chain entry and projects into a canary record.
Two sites × four presence combinations × four chain names × 64 opaque
reader patterns matched (2048/2048). The oracle determines 92 bytes
with absent msc and 97 otherwise. Other canaries check projection scope,
including the unresolved five bytes. Seven corruptions failed.

## Results and limitations

35 Rust tests, formatting, Clippy, prior replays and repeated optimized
builds passed. The two 558-byte locus_field comparisons remain raw
matches against locus-map-chain/visitors.json. No new compiled placement,
whole-record equality, reader internals, cleanup, copy relocation closure
or gate claim. No captured executable ran. Next compare the separate
sequence assembly and its missing trailing element paths against these
map defaults before sharing any behavior.

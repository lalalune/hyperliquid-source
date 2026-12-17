# RE-015 #3909 Locus map keys through chain continuation

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 18e66f1b3bb1d0a09687520bcabde4080fbab118.

## Reproduce

At this change, from repository root with Rust 1.95.0, Python 3.12,
Capstone 5 and binutils on Linux x86-64

```sh
q=research/work-items/RE-015-chain-codec-115/locus-map-chain
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

offline.log records input and build hashes, tool versions, FDE bounds,
selected ELF VA instructions and data. The calls at 0x1f7e318 and
0x4112b38 share RELATIVE slot 0x64e08f8 targeting the complete string
reader [0x5c56b60,0x5c56dcb). Its tag 2 branch joins the scanner error
store. Both other tags pass pointer and length to locus_field. Signed
table entries at index 5 from bases 0x5d1c60 and 0x7c17c4 select
the slot checks before colon consumption. The successful writes feed
the next iteration's guard. The no-key edge uses the ordered checks
from locus-map-completion. The two field pools agree through pdl.

## Implementation and comparison

Previously callers had to supply a decoded key and separately track
the chain slot. Independent MIT Rust in src/node115-chain-name-codec
shares quoted_text between chain and field readers. MapProgress::resume
consumes chain entries, returns sibling tags before the colon or checks
the required prefix at end of map. Visitor errors finish once. Rollback
for unsupported input is a model convention.

The static oracle uses both sets of field immediates, chain visitor
interpretations, error templates, masks and reader exits. 33,984 cases
matched across both callers including all chain-name tags, all eight
escape subsets of chn, duplicate errors before malformed values,
sibling tags, byte controls and 64 presence masks. Corrupt cursor,
depth, first flag, slot, result, line, column and message all failed.
33 tests, formatting, Clippy and the prior probes passed including
2,233,174 Unicode comparisons. No captured executable ran.

## Results and limitations

visitors.json refreshes the earlier locus-field-visitor placements for
controller review after two equal optimized object builds. One independent
Rust body still matches both 558-byte FDEs raw with zero masks, body
relocations, calls or external data. Compiler hex and offsets are in
each record. These are repeat confirmations. The scanner and quoted
reader are dependency paths. No new coverage, complete caller, unwind,
allocator, invalid UTF-8 or full gate claim. Next trace the remaining
map guards after pdl through defaults and final record construction.

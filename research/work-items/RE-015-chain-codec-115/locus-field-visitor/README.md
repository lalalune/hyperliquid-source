# RE-015 #3909 • Locus field visitor identity

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 8b615bd63e327a2614e275bf06f59dff3381da48.

## Reproduce

At this packet's commit from repository root on Linux x86-64 with
rustc 1.95.0, Python 3.12, Capstone 5 and GNU binutils run

```sh
q=research/work-items/RE-015-chain-codec-115/locus-field-visitor
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

The script runs the sibling json-chn-field offline Cargo checks and
probe, then compiles the actual library twice with rustc -O. The first
generation produced work/locus-results.json before a reference existed.
The retained replay compared against the frozen results.json successfully.
Source and lock hashes, exact versions, raw disassembly, object hashes and
outcomes are in offline.log. Only new Rust and static tooling execute.

## Evidence

The sibling caller packet links calls 0x1f7e344 and 0x4112b64 to the
complete FDE ranges [0x2a6d7a0,0x2a6d9ce) and [0x3bd3ad0,0x3bd3cfe).
Each compares length three, tests a little-endian word and terminal
byte for each label, and returns output in rax. Byte zero is success
and byte one selects indices 0 through 15 or fallback 16. The final
equality bit is subtracted from 16. Tag 5 selects chn at both tables.
The Locus label follows the RE-009 abci-state-read and RE-017 local
JSON hardfork pair caller observations. No unrelated field semantics
or ownership of the full callers inferred.

## Implementation and comparison

Previously only the chn predicate was implemented. Independent MIT Rust
locus_field in src/node115-chain-name-codec now performs the full decoded
field selection used by read_chain_field. The mutable pair models only
the initialized output prefix. No inferred error payload layout is needed.

Two identical objects. Both full 558-byte bodies match raw without masks.
All branches are internal. No calls, body relocations or external data.
Incoming caller and unwind relocations are separate from the matched
sections. results.json provides compiler hex, source digest, symbol and
object offsets, ELF VAs, file offsets, sizes and raw results for controller
registration review. One compiler body has two target placements.

24 Rust tests and 3,060 caller comparisons passed. Per site the independent
probe checked all 2,097,152 ASCII triples and five length/Unicode controls
against decoded label order. A flipped label, truncation and one mutation
at each of 558 byte positions failed per site. No full caller, unwind,
whole ELF or gate claim. Next determine the missing chn path at map end.

# RE-002 · MessagePack numeric visitor calls

Linux x86-64 node #115 has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [original collection](../RE-002-node115-rmp-serde-any-num-census/)
contains 1,117 complete unwound bodies of rmp-serde 1.3.0
`decode::any_num`. The question here is whether a caller that processes
the other MessagePack markers identifies the visitor for numeric values.

## What compared equal

| Basis | Functions | Bytes | Equal before placement |
| --- | ---: | ---: | ---: |
| Independent references | 1,103 | 782,894 | 730,015 |
| Selected by comparison | 14 | 10,027 | See original collection |

The [linked archive](linked-code.bin) and [placements](linked-comparison.json)
cover the first row only. The 16,313 fields were computed from source symbols,
ELF addends, caller and visitor evidence and the independent switch tables.
Each complete result matches the signed executable without a mask. A separate
four-byte shift at each field fails the comparison. The unplaced archive and
the previous relocation comparison remain available. No range credits the
callers, foreign methods, helpers, compiler identity or data as code.

The [other archive](finite-code.bin) and [candidate hashes](finite-comparison.json)
retain 3,319 trials for the remaining 14 cases. Each has one matching candidate.
Those cases use the measured instructions to select among complete placements.
They stay outside the independently predicted total. Neither row establishes
the concrete Rust application types or the original application build graph.

## Source and placement rules

The verifier rechecks all 56 source templates in the locked Rust build. It
matches their unplaced byte hashes, symbols, relocations, lengths and target
FDEs to the original collection. A PLT32 relocation names the corresponding
serde_core Visitor method. The two PC32 fields refer to a 33-entry compiler
switch table and a descriptor for the 27-byte short-read message. The latter
has one absolute relocation to the string, length 27 and tag 37. Eleven
target descriptors satisfy that layout. The verifier checks the compiler
table bytes against the [independent placement](../RE-002-node115-rmp-tables-link/)
before using its address.

The [Visitor build](../RE-002-node115-serde-visitor-link/) authenticates
the available methods, roles and code shapes. Each visitor FDE has its own
Expected vtable reference, formatter, Display thunk, common template and
error constructor. This replay reads those references from other functions.
It does not consume the earlier visitor prediction results. In particular
a numeric body never serves as the source of one of its own predictions.

A relocation in the target gives the address of a slot pointing to the
numeric decoder. Disassembly from another FDE's start must identify a call,
jump or register load from the slot. Direct calls or jumps to authenticated
default methods and a LEA of a single short-read descriptor in the same
containing function supply the other bindings. Of the accepted functions,
24 use a slot load. It establishes a reference without proving subsequent
execution. The rules favor branches, then single-table callers, then the
nearest eligible caller. In 1,055 cases there is more than one caller.

For 533 placements a caller refers to two visitor tables. A missing method
can eliminate one. When the source handles unsigned indices inline, a group
of default map and sequence methods identifies the key decoder. A decoder
that instead calls the unsigned default uses the group with string and byte
methods. Where both are containers, the inferred layout rule pairs the
numeric references and newtype arms in reverse order. For 217 placements
with duplicate method copies, the method closest to a sibling implementation
wins. These layout rules were inferred during inspection. They are not
universal compiler guarantees or blind validation on another binary.

For distant callers with incomplete local methods, compare the Expected
text to that of alternate vtables and require a unique implementation of
each needed role within a candidate. The nearest disjoint short-read
references before and after the function must agree within 64 KiB. This
identifies a single alternate set in eight cases. The 14 ambiguous cases
go to the separate search above. The verifier never retries a failed
primary candidate with the next closest address. All primary comparisons
passed. The counts are restricted to the original census.

## Offline replay

Use Python 3.14, Capstone 5.0.7, pyelftools 0.33, Rust 1.95.0 and the
cached locked crates. Follow the linked switch table build to populate
`work/rmp/build`, including its replay. Keep both harness paths unchanged.
The [rmp-serde](RMP-SERDE-LICENSE), [rmp](RMP-LICENSE) and
[Serde](SERDE-LICENSE-MIT) licenses accompany this packet.

```sh
p=research/work-items/RE-002-node115-rmp-number-link
v=research/work-items/RE-002-node115-serde-visitor-link
python3 -B "$v/rebuild.py" --build-dir work/visitors-build
deps=x86_64-unknown-linux-gnu/release/deps
python3 -B "$p/rebuild.py" "work/rmp/build/$deps" "work/visitors-build/$deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two object-backed comparisons agreed on the following offline output.
Neither the captured node nor a harness executable was run.

```text
1bf649bd87b2280d3220d4220676b8a5f9afa9982ff31be04f6014a108bd50e9 linked-code.bin
741dbe376e018d667a07bd48deaceb82cf61237c1136d46e846679b8e636e693 linked-comparison.json
a9e3a08087ce62c39faf3803c2aa9b175a3f50cf5b21538996996c080fa701b6 finite-code.bin
230724ddec3439f4df19cce974d564a0565f807fc949d58e05b6792540aaba95 finite-comparison.json
```

The initial registry replay flagged the first updated numeric record at
0x14b6870 as a duplicate. The original census treats every sibling record
with start and end keys as a separate interval claim. Like the BTree
placements, these updates now use the original IDs plus lengths. Both
the original bounds and the target FDE ends are still checked. The
linked bytes are unchanged.

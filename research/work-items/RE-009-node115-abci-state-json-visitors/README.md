# RE-009 #3923 · Can rustc emit the 2,115-byte ABCI JSON state visitor?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF analysis, virtual addresses. Reference `7f21f18d2f` and
the [second reader](../RE-009-i3923-abci-json-restore/) at `93f661b2c0`.
Comparison registrations were rechecked against `7d2f6c337a`.

## Observation

The [earlier probe](../RE-009-node115-abci-json-restore/) emitted 2,112
bytes. Its map allocation failure followed the field errors. In #115, the
sequence failure at +0x629 and map failure at +0x63e are adjacent. The map
jump at +0x64e to +0x72a needs five bytes. The earlier jump at +0x6bb
occupied two bytes. The [inventory](../RE-009-node115-abci-inventory-v2/inventory.tsv)
attributes both visitors to the ABCI state type.

| Caller chain | Visitor FDE interval | FDE | LSDA | Result |
| --- | --- | --- | --- | --- |
| 0x26a382e → 0x1d74270, 0x1d742ba → visitor | [0x1f3d760,0x1f3dfa3) | 0x10c6024 | 0x1ddb88 | 1,823/2,115 raw, 1,815/1,815 outside 75 fields |
| 0x422e62e → 0x3ef18b0, 0x3ef18fa → visitor | [0x404c260,0x404cb22) | 0x12876f8 | 0x3229d0 | 1,942/2,242 raw, 1,934/1,934 outside 77 fields |

Both bodies dispatch on `[` and `{`. The map compares an eight-byte key
against `exchange` at +0x16d and +0x175. Both routes call the same child
at +0x276 and +0x378, targeting 0x1f2bd40 or 0x40908e0 respectively.
They compare the leading 32 bits at [rsp+0x27d0] against 2. The successful
paths allocate 0x27a8 bytes. Slot 0x64df508 names memcpy. Two register
calls use r15 after the load at +0x283. The failing paths pass alignment 8
and size 0x27a8 to the routine reached through 0x64df490.

## Reconstruction and controls

[reader.rs](reader.rs) derives a one-field state. It deserializes the
child before allocating a box and initializes the box with `Box::write`.
The [layout witness](exchange.rs) adapts the second reader's 16 map
fields and two-mode discriminant. Its synthetic fields give size 10,152
and alignment 8 with nontrivial destruction. No private payload schema
or drop implementation follows from these choices.

The safe allocation helper lives in an rlib. ThinLTO can import it with
its own LLVM branch weights. Using `-Cllvm-args=-likely-branch-weight=1400`
on that dependency emits the observed cold-block order. With the same Rust
source and default weights, rustc reproduces every byte of the earlier
2,112-byte candidate. The previous object remains in its packet and the
registration retains it under `prior_candidate`. The weight is a probe
parameter. The production compiler settings remain unknown.

With default weights and `--cfg io_context`, an extra user of
`std::io::Error` changes inlining of the error cleanup. This emits the
second visitor, including its two calls to 0x3f38b20. The shorter body
calls the ErrorCode cleanup at 0x1daeb80 instead. The second object
equals the previously published 2,242-byte body before relocation.
Only 0x1f3d760 receives replacement code credit.

## Bindings

[census.json](census.json) contains symbol references, measured helper
extents, raw difference offsets, caller-dependent bindings, comparison
masks and unwind records. [bodies.bin](bodies.bin) concatenates the two
unmodified STT_FUNC bodies in table order. Each has one match among all
same-size FDEs, six and five candidates respectively. The verifier masks
only four-byte PC32, PLT32 or GOTPCREL operands with addend -4 from the
compiler objects. It decodes every such target operand and checks
destination, symbol role and field placement. Both complete bodies agree
after resolving those fields. Every local jump retains its rustc encoding.
Source and target CIE, CFA program, personality, LSDA and type records
agree after resolving link-time pointers through `unwind_compare_115`.
There are 34 and 35 LSDA call sites. The verifier flips each fixed byte,
tests a redirect at each masked field and checks every data byte.

[data.bin](data.bin) holds each compiler promotion followed by its
complete UTF-8 literal `struct AbciStateDe with 1 element`.

| Visitor offset of PC32 | .data.rel.ro &str | .rodata text | Bytes |
| --- | --- | --- | ---: |
| +0x53e | 0x6420348 | 0x5d2ae8 | 16 + 33 |
| +0x559 | 0x647b670 | 0x7c26c4 | 16 + 33 |

The argument setup leads to invalid_length calls at +0x54b and +0x566.
Each 16-byte section has an absolute compiler relocation at offset zero
to its own 33-byte section, with zero addend. Both linked slots have
R_X86_64_RELATIVE pointing to their respective literals. All 98 file
bytes agree, including the 16 zero pointer bytes. Swapping either addend
is rejected despite equal string contents.

The [existing slice comparisons](../RE-009-node115-abci-expected-strs/)
already cover 0x6420348 and 0x647b670. Both remain in the evidence.
Only the 33-byte literals at 0x5d2ae8 and 0x7c26c4 are added to the data
registry, giving 66 new matching bytes with no relocation masks.

The Expected vtable headers and target method pointers are checked as
references, as are the key and the missing/duplicate templates. The locked
serde_json 1.0.152 probe places the read.rs panic at 570:9 for both
visitors. The de.rs positions are 1849:17 and 1838:17. Path prefixes
differ, so only suffixes and coordinates are checked. These locations,
the vtables and the shared literals receive no additional credit.

## Reproduce

Run from the repository root with Ubuntu 24.04 x86-64, rustc and Cargo
1.95.0, LLVM 22.1.2, GNU ld 2.42, Python 3.12.3 and Capstone 5.0.7.
The build uses the [locked dependency graph](../RE-015-node115-constants-crate-identity/harness/)
offline with one Cargo job. It compiles two independent sets of the
reader, witness and control in fresh directories. Each reader uses opt-level
3, checked overflow, v0 symbol names, 16 codegen units, ThinLTO and
save-temps. [rebuild.py](rebuild.py) lists the exact flags. Only our tests
execute. They check map and sequence values, escaped and unknown fields,
missing and duplicate fields, child errors, extra elements, truncation
and all trailing ASCII bytes at optimization levels 0 and 3.

```sh
p=research/work-items/RE-009-node115-abci-state-json-visitors
mkdir -p work
python3 -B "$p/verify.py"
python3 -B "$p/rebuild.py" work/abci-state-json-visitors >work/abci-state-json-visitors.log
diff -u "$p/offline.log" work/abci-state-json-visitors.log
python3 -B -m unittest tests.test_abci_state_json_visitors_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`verify.py` replays the stored capture. `rebuild.py` also extracts the
compiler objects and compares the capture. Rust and LLVM symbol hashes
are compared by equality class across build paths. The body, relocation
and data bytes are always checked exactly. `--write` on the rebuild command
regenerates the packet outputs and its two shards. Registry index pins
and catalogue generation are separate integration steps.

## Limits

For each visitor, 18 of 22 distinct helper definitions compared match
outside their own relocation fields. The 1,069-byte parse_str differs
from the 619-byte target. The two child readers measure 27,765 and
28,332 versus 13,678 and 13,747. The ordinary and unwind drop candidates
each measure 3,473 versus 3,451 or 3,627. No credit is taken for helpers.
Allocator code, transitive calls, full linking, authenticated checkpoint
behavior and whole-node identity remain open. No milestone change is
requested. Can the two distinct child readers be emitted from a common
payload layout with the separately observed JSON field order?

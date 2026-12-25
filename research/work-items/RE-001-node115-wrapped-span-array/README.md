# RE-001 #3929 · Wrapped ring cleanup at 0x230c870

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
A rustc 1.95.0 ThinLTO reconstruction matches all 227 bytes of the
complete FDE [0x230c870, 0x230c953) at the observed layout.

The [earlier tuple probe](../RE-001-i3929-wrapped-span-order/README.md)
reproduces 192 of 195 bytes outside compiler fields. Its empty path clears
esi, r14d and eax. Binding the same three span bounds through an array in
[probe.rs](probe.rs) clears r14d, esi and eax, resolving offsets 77–79.
The nonempty path still splits at the capacity and preserves the prefix
guard on unwind. The release stride is 248. The compiled section matches
199 bytes directly and all 195 bytes outside the eight 32-bit fields.

## Layout evidence

[The replay](rebuild.py) derives the five destinations from the separate
1,003-byte caller at 0x2351d60 before comparing the subject. Caller offsets
940 and 970 establish the entry. The destination assignments use the following
observed relationships, so the result depends on the measured layout.

| Role | Caller offsets | Destination |
| --- | --- | --- |
| Other tag | 561, 576 | 0x2480500 |
| Span release | 615, 626, 686, 697, 803, 872 | 0x24acd80 |
| Deallocation slot | 653, 726, 836, 899 | 0x64df4a0 |
| Unwind PLT | 908, 986 | 0x63f0a50 |
| Cleanup panic slot | 847, 913, 991, 997 | 0x64df4c0 |

The [248-byte deque collection](../RE-001-foundation-deque-collect/README.md)
at 0x236c270 supplies six more references to the same release function.
Each relocation uses the emitted kind and addend. There are no relaxed
instructions, exclusions or residual masks. Omitting any field, moving its
destination by one, shifting either boundary together or flipping one bit in
each linked byte fails the comparison.

An owner-only build gave the same code and four extra trailing unwind
padding bytes. The separate tag-three control uses an external fallback
and produces a 228-byte section. Including it in the same codegen unit
also reproduces the 84-byte CFA field without padding removal. The CIE,
personality, type references and 33-byte LSDA with five call sites agree
under the repository unwind parser. The parser handles the relocated
personality and LSDA pointers separately. The original Rust types, compiler
partition, helper bodies and whole binary remain unknown.

## Offline replay

Run from the repository root with the pinned artifact, FDE index and Rust
1.95.0 installed.

```sh
python3 -B research/work-items/RE-001-node115-wrapped-span-array/rebuild.py
```

The script checks [compiler bytes](compiler.bin), [placed bytes](placed.bin)
and [comparisons](records.json). [Offline log](offline.log) records the
observed results. Neither captured nor generated code runs.

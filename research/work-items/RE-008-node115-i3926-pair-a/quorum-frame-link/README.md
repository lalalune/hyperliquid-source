# RE-008 #3926 · Quorum unwind linkage

Consensus, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c40b104652338505b2f351ea80a869f5a7d1bfb0. MIT static comparison.
The parent verified CFI instructions and two exception tables but left
the CIE and personality references open.

## Reproduce

At repository root with pyelftools 0.33 and rustc 1.95.0 installed
through rustup. Here PYTHONPATH=work/elf3926 uses the package from
the collector-call-placement replay.

```sh
export PYTHONPATH=work/elf3926
p=research/work-items/RE-008-node115-i3926-pair-a
d=$p/quorum-frame-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
w=$(bash "$d/build.sh")
rustc -Vv
ar --version | head -1
python3 "$d/check.py" "$w"
```

See trace.log for versions, SHA-256 inputs, compiler sections, raw
records and complete placed bytes. build.sh follows the parent's
independent Rust construction with the same local dependencies, compiler
options and lockfile. Two builds match the prior six object hashes and
base rlib. A second pair in a different scratch directory reproduces
the trace. No captured execution or dynamic unwinding.

## Evidence and comparison

All coordinates are ELF VAs. The three selected header pairs at
0xbde1a4, 0xbd72ec and 0xbc39b4 use signed offsets relative to
0xb9ea40. Their function and FDE addresses agree with the parent
code windows and frame offsets. Compiler PC32 relocations identify
the text and optional LSDA sections. The CIE offset is a backward
distance from FDE+4. PC32 uses destination minus field VA, addend
zero. No bytes masked.

| Code range | FDE | Raw bytes equal | Placed |
| --- | --- | --- | --- |
| 0x28aa050..0x28aa36e | 0x115499c | 73/84 | 84/84 |
| 0x2738a80..0x2738c7f | 0xd51234 | 73/80 | 80/80 |
| 0x2387b20..0x2387d36 | 0x10fff38 | 29/40 | 40/40 |

The count predicate uses the first zR CIE at 0xca6ed8 (24/24 raw).
The other two use the same zPLR CIE at 0x103d604 (28/32 raw,
32/32 placed), also referenced by the separate FDE at 0x13cdbbc
for the previously mapped personality 0x5cad7b0..0x5cadd4f.
Both compiler objects reference DW.ref.rust_eh_personality at CIE+19.
Encoding 0x9b requires indirection. The referenced eight-byte compiler
cell carries R_X86_64_64 for rust_eh_personality. Its target counterpart
at 0x64efa28 is zero on disk with a unique symbol-free RELATIVE
record at 0x15f798 and addend 0x5cad7b0. This checks a known binding,
without predicting linker layout.

The 260 distinct CIE/FDE bytes match after placement. Another 68 LSDA
bytes and eight cell bytes match directly. The 24 header and 24 RELA
bytes in the trace are reconstructed structural checks from known
coordinates. They carry no compiler raw-match credit. Switching the
CIE for any frame or addressing the routine directly fails. The first
negative trial attempted to encode an impossible forward CIE distance
as unsigned. The replay compares recovered addresses instead. All
384 individual low-bit corruptions fail exact comparison.

No registry request, additional code coverage or full gate. Personality
body equivalence, runtime unwinding, the meaning of individual landing
pads and other ownership paths remain open. Next decode the caller
LSDA actions against both temporary-set drops and the resume path.

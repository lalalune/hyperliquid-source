# RE-001 #3929 · Displaced scheduler object cleanup

Component node-runtime, cross-module linkage. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 4649b9445fd533234a59c2a5a02f7ab3c084c0a5. Static offline comparison.

## Reproduce

From repository root, Python 3.12.3 with Capstone 5.0.7 and pyelftools
0.33, GNU readelf 2.42, Linux x86-64 rustc 1.95.0 LLVM 22.1.2.

```sh
p=research/work-items/RE-001-node115-entry-start/displaced-core-5cf8810
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" > /tmp/displaced115.txt && diff -u "$p/offline.txt" /tmp/displaced115.txt
```

Replay first checks the [caller](../core-return-5cfc620/README.md) against
its complete recorded output including target hash, readelf -wf and -rW
selections and compiler identity. It uses the same frame reader and ELF VA
mapping. Only temporary Rust objects are built. No target execution.

## Evidence

The caller left the contents of the discard helper unresolved. On a nonnull
displaced pointer the call at 0x5cfc65d enters [0x5cf8810,0x5cf888a).
offline.txt retains the full FDE disassembly, all seven outgoing transfers,
dynamic slots and four LSDA rows at 0x404bd8. Addresses are ELF VAs.

The call at 0x5cf881f receives object+64. After it returns, a nonzero
word at +64 selects slot 0x64df4a0 with the pointer at +72, that word
shifted left three and zero. This is the same relocated destination
(0x635de30) used by the caller for the outer 152-byte block. The leading
dword 3 skips a tail transfer to 0x5cf7eb0. If the first call unwinds,
0x5cf8854 repeats the conditional storage release and tag check, then
calls the state helper when needed and resumes unwinding. A nested unwind
from that call selects 0x5cf8884 and slot 0x64df4c0 to 0x1680cab.

## Comparison and limits

Independent discard.rs uses two ordered Rust guards. Two identical
rustc --edition=2021 --crate-name=displaced --crate-type=lib -O
-C relocation-model=pie --emit=obj builds, no Cargo dependencies.
Controller candidate for dependency review. Raw 98/122 bytes equal,
122/122 after seven explicit relocations, no masks. Exception section
28/28 including padding. Changing skip tag 3 to 2 differs at both
decimal offsets 46 and 97. Single-bit corruptions of the unwind-path
state call and first landing offset also fail equality.

Storage capacity, element ownership and state names are inferred.
The wrappers model external call boundaries only. No helper body identity,
runtime path frequency, integrated Rust linkage, full ELF or gate claim.
Next compare 0x5cf7eb0 and resolve which state variants release resources.

# RE-001 #3929 · Single-DEX map key collectors

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base cd48e6e269. Foundation allocation, rust-alloc. ELF VAs throughout.
Can the two empty S3 collectors with 32-byte ring rows be distinguished
despite the same unlinked instruction bytes?

## Evidence

| Complete .text FDE | Direct calls | Tree next | Value address within node |
| --- | --- | --- | --- |
| 0x5b9c450..0x5b9c707 | 0x55e5c5b and 0x55e6abb | 0x513a520 | base + 0x110 + 4i |
| 0x5b9e930..0x5b9ebe7 | 0x55e5f3b and 0x55e621b | 0x5134c20 | base + 0x114 + i |

The four [single-DEX validators](../RE-010-i3924-action-dispatch-map-single-dex-wave5/README.md)
call these collectors at +0xeb. The 32-byte row stride alone leaves the
size of V ambiguous. Tag 2 uses a pair of spans, promotes the second
when the first is exhausted, and advances 32 bytes per row. The other
path calls BTreeMap Iter::next. The output keeps one pointer per row.
Both next functions use 24-byte key slots. Their value strides and
16-bit node length offsets (0x13e and 0x112 respectively) distinguish
the layouts. This refines the 8-byte V stand-in in the caller probe.

## Implementation and results

keys.rs uses the repository L1Map iterator over String keys with u32
and u8 stand-ins. It collects key references through alloc Vec::from_iter.
The nominal types, signedness and actual wrappers remain inferences.
The two source symbols occupy separate compiler sections. Their raw
bytes match one another. Their relocation tables reference different
iterator symbols at +93 and +452. The verifier follows each edge to
the source iterator, decodes the value scale, base displacement and
node length offset, and requires all three on the corresponding target.
Interchanging the two assignments fails in both directions.

Each collector matches **668/695 raw and 663/663 outside eight four-byte
PLT32/GOTPCREL fields**. Both 24-byte exception tables match, at
0x3fa4a0 and 0x3fa6f4. [records.json](records.json) preserves the FDEs,
source offsets, symbol names, destinations and exact differences.
All field destinations, the three allocator GOT addends and the resume
import are checked. Opcode, truncation, LSDA and each displacement
mutation fail in both cases. [offline.log](offline.log) retains results.

The local next functions measure 503 bytes against 535. They provide
layout evidence only. The complete target bodies are separately checked
against [Wave 20](../RE-002-node115-wave20-mono-link/linked-code.bin)
at offsets 257743 and 247021. Neither next nor shared reserve 0x5963a10
is claimed. The latter's implementation, allocation paths, CFI and
whole-program placement remain open. No gate change.

## Reproduce

Linux AMD64, rustc 1.95.0 (59807616e), LLVM 22.1.2, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7. The genesis probe lock supplies
tikv-jemallocator 0.6.0. Two units and LLVM inline threshold 100
keep the iterator calls out of line. The default 16-unit build with
default inlining produced two 1158-byte collectors. Only saved ThinLTO
objects are read. No probe or capture is executed.

```sh
set -eu
p=research/work-items/RE-001-node115-dex-map-key-collect
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/dex-keys-a work/dex-keys-b; do
    python3 -B "$p/replay.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
```

Initial capture used --record and --register before make catalogue.
Both builds must reproduce objects.bin and records.json. Next trace the
validators' input decoders to distinguish concrete one-byte value types.

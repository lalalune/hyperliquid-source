# RE-002 #11387 #3929 · Bridge2 and ExchangeMisc byte-sequence readers

Foundation, vendored-crates. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ea08a19031. Static ELF reads and offline Rust builds only.
Which SeqDeserializer specializations explain the two repeated pairs
of 177-byte readers, and do their error paths distinguish the types?

## Observed

[sequence.py](sequence.py) checks direct calls from the FDEs at
0x185f330 and 0x2fe66b0. Both parents call the Bridge2 reader at
+0x921 and ExchangeMisc at +0x30f8. Each reader advances a byte iterator,
increments a checked count and calls a different visit_u8. The last
column is the length-bounded text passed to the formatter.

| Parent call | Reader | Copy bytes | Visitor | Vtable | Expected::fmt | Literal |
| --- | --- | ---: | --- | --- | --- | --- |
| 0x185fc51 | 0x233dfb0 | 488 | 0x291ede0 | 0x643c1f8 | 0x292c7b0 | struct Bridge2 |
| 0x1862428 | 0x2340540 | 248 | 0x2c68a00 | 0x644bfd8 | 0x2c7d350 | struct ExchangeMisc |
| 0x2fe97a8 | 0x3b6c9e0 | 248 | 0x3c2e2c0 | 0x6474698 | 0x3c4d030 | struct ExchangeMisc |
| 0x2fe6fd1 | 0x3b703a0 | 488 | 0x44d2ad0 | 0x6489b40 | 0x44dc450 | struct Bridge2 |

All four complete FDEs match whole STT_FUNCs, 162/177 raw and 161/161
fixed per FDE. Two distinct compiled bodies (354 bytes) cover four
separate target extents (708 bytes, 648 raw equal). Each address is
registered once. [records.json](records.json) stores per-site edges
and [bodies.bin](bodies.bin) the unplaced bodies. No helper credit.

Only four 4-byte object fields per reader are excluded. PLT32 +79
calls the visitor, GOTPCREL +145 selects memcpy, PC32 +167 addresses
a Location, GOTPCREL +173 selects panic_const_add_overflow. The two
Location addresses are 0x642e2b8 and 0x6473f88. Both name
serde_core/src/de/value.rs:1096:17. The line and column agree with
the compiler, while the absolute path lengths are 64 versus 63 for the primary build.

The 125-byte visitors, 25-byte formatter bodies, 16-byte Display
dispatchers 0x2d49fb0 and 0x452a050, 705-byte Unexpected formatter
0x5c4f380 and 154-byte rmp-serde custom errors 0x18be120 and
0x3046740 qualify outside their own object fields. Each vtable's
32 bytes agree before RELATIVE placement. Its offset-24 method and
the invalid-type format string at 0x44f07a are checked. CFI agrees
after trailing zero padding removal. These FDEs have no LSDA.

## Inference and controls

[lib.rs](lib.rs) models the unsigned-byte error path. The two-variant
field and word arrays supply a niche and the two observed sizes.
These are layout stand-ins. The original fields and successful record
decoding are unknown. Copied and Cloned give identical machine bodies.
Using one probe per parent demonstrates the ambiguity. It does not
assign an iterator choice to either parent. Swapping the record sizes,
omitting the visitor relocation, shifting a target one byte and corrupting
its first bit all fail. Removing the two retained visitor function pointers
keeps the readers but produces 122-byte visitors. The matched build uses
an explicit out-of-line visit_u8 and retains both pointers.

The probe uses serde_core 1.0.229 through serde with derive, rmp-serde
1.3.0, and the existing jemalloc ABI model. The previous build changes
only the Serde family to the vendored 1.0.228 release. Both reader bodies,
both error paths and the overflow source coordinates still agree. Its
Location path is 61 bytes. The observed pair cannot distinguish these
releases. Exact versions, original
inlining decisions, panic paths, recursive formatter/data bindings,
allocator and final ELF placement remain open. No gate change.
Next compare the two parent sequence readers at the four call sites.

## Reproduction

From the root with fresh work/seq-115 subdirectories. [build.sh](build.sh)
uses the locked vendored content harness dependencies, rustc 1.95.0,
release opt-level 3, overflow checks, ThinLTO and default release CGUs.
The comparison requires both runs to agree for all four variants.

```sh
p=research/work-items/RE-002-byte-sequence-records
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/sequence.py" --replay
for run in first second; do bash "$p/build.sh" "$run"; done
python3 "$p/sequence.py"
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

To regenerate, run sequence.py --write, register.py --apply and make catalogue.

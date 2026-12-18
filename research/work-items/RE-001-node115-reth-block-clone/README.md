# RE-001 #3929 · Sealed block clone before Reth115 conversion

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c5ea6f6edc plus this lane's RE-001-node115-genesis-account-cleanup
comparator. Foundation allocation, vendored-crates. Can one generic
sealed block clone explain this empty S3 row, both vector clones and
the unwind paths? Addresses below are ELF VAs.

## Observations

[records.json](records.json) retains the complete symbol and FDE bounds,
unplaced hashes, raw differences, compiler relocations and exception tables.
The clone's FDE is at 0x13c570c. Three independently decoded callers pass
the result to GOT 0x64e22d0 (RELATIVE to 0x176b890) on the next call.

| Caller | Direct clone call | Conversion call |
| --- | --- | --- |
| 0x5af7a60 | 0x5af7a7d | 0x5af7a88 |
| 0x5af7b60 | 0x5af7b82 | 0x5af7b8f |
| 0x5af7fd0 | 0x5af7feb | 0x5af7ff8 |

The first [writer](../RE-011-node115-evm-block-wrapper/README.md)
places the clone at rsp+0x368, writes the converted output at rsp and
loads Reth115 at 0x93e49a. The [wire converter](../RE-011-node115-evm-block-wire-176b890/README.md)
independently fixes the input layout. State 2 at +0x300 selects a
32-byte cached hash at +0x309. At 0x5ba7416 the clone calls 0x5b550b0
for the header. The calls at 0x5ba7450 and 0x5ba7461 pass +0x330 and
+0x348. The latter vector calls the very same header clone. The former
uses 336-byte elements, consistent with the [Vec probe](../RE-001-i3919-vec-clone-t336/README.md).
The optional final vector uses the capacity niche at +0x360 and
48-byte elements. The count limit at 0x5ba748f is floor(isize::MAX/48).
Cleanup calls 0x5b26350 and 0x5b145b0, then drops the header Bytes
through vtable offset +32 at 0x5ba75c4.

## Inference and scope

The cached header, block body and three conversion edges support a
reth-style SealedBlock Clone monomorphization. This is dependency
attribution. The original Rust path and private fork revision remain
unknown. The independent block.rs models observed field placement with
repr(C), real once_cell and Bytes, and Clone over a generic block body.
The transaction's Bytes models an unwind-capable drop. Its position
inside the transaction is an assumption. The remaining element fields
are opaque. No claim on element semantics, the header or transaction
clone bodies (0x5b550b0 and 0x5acd160), drop callees, concrete vtables,
allocator implementation, CFI or whole-program identity.

| FDE, exclusive end | Raw equal | Equal outside fields | LSDA equal |
| --- | ---: | ---: | ---: |
| 0x5ba73c0..0x5ba75db | 498/539 | 491/491 | 60/60 |
| 0x5b48d60..0x5b48e8a | 272/298 | 266/266 | 40/40 |
| 0x5b45d00..0x5b45e26 | 270/294 | 262/262 | 40/40 |

Only the first row is registered. The other rows check callees by
following the actual Vec clone symbols. Masks cover only four-byte
PLT32 and GOTPCREL fields. All target displacements are checked.
No target bytes enter objects.bin. Truncation, opcode and LSDA edits
and one-bit changes to every displacement fail (37 controls).
Replacing the transaction Bytes with 32 plain bytes yields 559 bytes.
An earlier probe with an opaque 336-byte transaction and a non-unwinding
Drop matched the 539 instruction bytes outside fields but failed its
LSDA at 0x3fafc4 (call-site length 10 instead of 20 at +0x24).
The exception comparison is required. No acceptance gate changes.

## Reproduce

Linux AMD64, Python 3.12, pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0
(59807616e), LLVM 22.1.2. build.sh uses the locked genesis probe
dependencies offline (bytes 1.11.1, tikv-jemallocator 0.6.0) and vendored
once_cell 1.21.4. Two codegen units and inline threshold 100 are probe
choices. Only intermediate ThinLTO objects are read. No captured or
probe executable runs.

```sh
set -eu
p=research/work-items/RE-001-node115-reth-block-clone
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/block-clone-a work/block-clone-b; do
    python3 -B "$p/replay.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
```

Initial generation used --record and --register before make catalogue.
Two builds must reproduce both objects.bin and records.json. Next
compare the 0x5b550b0 header clone against a full header layout.

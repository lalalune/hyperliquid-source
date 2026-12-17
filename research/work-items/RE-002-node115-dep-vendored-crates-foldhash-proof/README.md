# RE-002 #3929 · FoldHash long-input boundary

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `bba22bb63cb4b1e39516eee1911ce640fd55de4a`. Addresses are ELF VAs.

## Observations

[Vendor inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[build provenance](../RE-002-build-provenance/provenance-115.json) leave the
version blank. The ELF confirms the rustc 1.95.0 and LLD 22.1.2 stamps.
[Overflow census](../RE-002-node115-vendor-overflow-census/census.json)
record 95 lists candidates 0.1.5 and 0.2.0 for
`node115-ovf-vendor-1770830`. Its unlinked digest matches this 0.2.0
rebuild. The list alone cannot assign identical objects to both releases.

With the same compiler, std feature, optimization level 3, overflow checks
and source directory remapping, the published Zlib archives give different
results. [Raw output](offline.log) includes archive pins and object hashes.

| Release and archive VCS revision | Long helper bytes | Compiled location |
| --- | ---: | --- |
| 0.1.5 · 42461756c3760f9165c90d9626a49e36980a1e47 | 439 | 280:34 |
| 0.2.0 · 8f878c636fda9c9e93384824ea45e06d03f009f5 | 563 | 334:55 |
| 0.2.0 with overflow checks off | 532 | no reference |

The 0.1.5 file ends at line 284. Its checked subtraction indexes the
medium tail. In 0.2.0 line 334 subtracts 16 from the remaining length.
The node branches below 16 at 0x177084c to 0x17709ab. That block loads
0x6410ac0 into RDI and calls through 0x64df848. The former has a RELATIVE
pointer to 0x438b11, the exact 57-byte path, followed by 57, 334 and 55.
The latter resolves to 0x1681e40 whose LEA references the 33 bytes
`attempt to subtract with overflow`. Treat the panic call as nonreturning
for CFG traversal. The verifier checks actual FDE headers against the
index, reaches all decoded instructions of each compared body and checks
the compiler's filename relocation and location payload separately.

**Coordinator candidate** — upgrade the existing 0x1770830..0x1770a63
window from 555 to 563 compared bytes. Encode PC32 at +382 to the
location and GOTPCREL at +388 to the subtraction panic slot, each with
addend -4, as destination minus field VA minus four. No masks remain.
The location comes from the unique filename relocation and the panic slot
from the diagnostic helper's RELATIVE binding. No target bytes are used
as compiler output. Four shifted bindings across three bodies and a
mutated conditional branch in a copy of the target fail equality.

The [earlier array analysis](../RE-002-node115-hashbrown-revm-array-link/)
identified two 32-byte array callers. The independent caller.rs uses
standard Hash on [u8; 32] with fast::FoldHasher. Its undefined symbol
matches the compiled helper definition. Both 127-byte FDEs at 0x1452150
and 0x24b6f80 match with GOTPCREL +117 to 0x64dfa80, the slot resolving
to 0x1770830. Both are already credited. No new ranges or gate changes.

## Interpretation and limits

0.2.0 explains this boundary without local edits. This rules out the
tested pristine 0.1.5 build here, leaving other versions, concurrent
copies, private edits elsewhere, exact application types, Cargo pins and
global flags open. The probes remap paths and compile objects directly.
They do not reconstruct the original link. No vtable is needed here.
The panic helper is diagnostic evidence only. Its downstream transfer
to 0x1680e80 remains outside comparison. A separate comparison of seed
initialization could further constrain fork behavior. No captured code ran.

## Offline replay

Use the two archives named below with hashes in verify.py. For staging,
the public URL pattern is https://static.crates.io/crates/foldhash/foldhash-VERSION.crate.
The test used the local Cargo cache for 0.2.0 and the pinned public
0.1.5 archive. With the authenticated ELF and work/index/node-115-fde.tsv
present, run from the repository root in Bash.

```sh
set -e
make doctor >work/fh-doctor 2>&1
make verify >work/fh-verify 2>&1
p=research/work-items/RE-002-node115-dep-vendored-crates-foldhash-proof
python3 "$p/verify.py" work/fh/foldhash-{0.1.5,0.2.0}.crate >work/fh/replay.log
diff -u "$p/offline.log" work/fh/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Tool versions are recorded in the log. With different Python or library
versions inspect header differences separately.

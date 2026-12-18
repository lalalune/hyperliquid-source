# RE-009 #3923 · Grouped and flat begin-block drivers

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on 80ec0ff75d and the [begin-visit](../RE-009-abci-begin-visit/README.md)
trace. Which slicing operations feed the two begin-block callbacks?
The [inventory](../RE-009-node115-abci-mapped-inventory/inventory.tsv)
brackets the two functions under abci. Both are Rayon dependencies.

## Evidence

ELF virtual addresses with exclusive ends. [census.json](census.json)
retains FDE bounds, raw call bytes and both paths to removal operations.
In 0x54b66b0 the call at 0x54b87ff sends the same count in rdi
and r9, a pointer in r8, zero in esi and one in ecx. The next call
at 0x54b880a receives r14 and r15 as its two arguments.

* 0x5b35340..0x5b355cb compares half the logical length with the
  minimum at +0x27. A serial pass skips an empty input at +0x33,
  scales length by 512 and steps through groups. At +0xea and +0xee
  it loads the pointer and count at offsets 8 and 16. Each group can
  split again through 0x59eeab0. The serial path skips zero entries,
  calls 0x5942dc0 at +0x166 and steps 288 bytes. The outer split
  checks for borrow at +0x1e0 and calls 0x59ee600 at +0x25b.
  That worker jumps to 0x59e2910 which calls back to 0x5b35340.
* 0x5b34420..0x5b34538 uses one length for splitting and traversal.
  It constructs a minimum of one, halves the count at +0x5a and
  calls 0x59eef80 on split. Zero count exits at +0xd9. The serial
  loop calls 0x5943f40 at +0xf6 and advances by 288.

[drive.rs](drive.rs) models the first as par_iter_mut followed by
flat_map over vectors and for_each, the second as for_each on a
single mutable slice. Group and Entry are layout hypotheses. The
callbacks model separate external operations with a local scratch
address. No application payload, scratch type or visitor identity
is established by the drivers.

## Implementation and comparison

Two rustc builds reproduce [bodies.bin](bodies.bin) and the evidence.
Both full STT_FUNC bodies agree outside the actual four-byte PC32,
PLT32 and GOTPCREL operands with addend -4. CFI agrees, with no LSDA.

| Start | Raw equal | Outside relocations | Fields |
|---|---:|---:|---:|
| 0x5b35340 | 617/651 | 611/611 | 10 |
| 0x5b34420 | 266/280 | 264/264 | 4 |

Re-encoding decoded destinations tests placement consistency. The
flat driver is unique in the equal-length FDE census. The grouped
body also qualifies at 0x5b3d500. Its worker 0x59ef100 jumps to
0x59e3620 which reenters that alternate body. This is the only
destination difference. It is excluded. All four worker and callback
swaps pass masking and fail placement. Flipping one bit per byte
rejects all 931 mutations after placement. A 296-byte entry preserves
both lengths and fails both comparisons. A 520-byte group yields a
661-byte outer bridge while the flat driver still qualifies.

The panic message agrees at 0x93ebae. Location 0x64bcc08 agrees
by crate-relative path rayon/src/slice/mod.rs and line 984 column 40.
Absolute paths differ. Of the referenced functions only panic_fmt
qualifies independently in this build. TLS, registry, worker and
callback implementations remain open here. No additional helper,
vtable, complete linker layout or gate claim. Next resolve the local
callback argument in the join at 0x59e5780.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12 and the
repository analysis dependencies. The [verifier](verify.py) uses the
locked [row-lists](../RE-009-abci-row-lists/README.md) offline build
including Rayon 1.10.0 and tikv-jemallocator, rustc 1.95.0, LLVM
22.1.2, edition 2024, opt-level 3, overflow checks, PIE, eight CGUs,
ThinLTO, staticlib, saved objects and inline threshold 1000.
No probe or target is executed. See [offline.log](offline.log).

```sh
d=research/work-items/RE-009-abci-begin-drivers
rustfmt +1.95.0 --edition 2024 --check "$d/drive.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/driver26fresh.log
cmp "$d/offline.log" work/driver26fresh.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x54b87bf --stop-address=0x54b880f artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b35340 --stop-address=0x5b355cb artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b34420 --stop-address=0x5b34538 artifacts/node/115/hl-node
```

To add both windows to a base without them, run
`bash "$d/register.sh"` followed by `make catalogue`.

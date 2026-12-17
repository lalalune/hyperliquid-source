# RE-009 · #3910 · Placing the storage state-root builders

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d0a4de5db0 plus the archive and cleanup lane commits. Static only.
All addresses are ELF virtual addresses. Can the existing three complete
FDEs be reproduced without ignoring their 105 external operands?

## Evidence

| Extent | FDE | LSDA | Linked probe equal | Placed equal |
| --- | --- | --- | ---: | ---: |
| 0x269a1b0..0x269ab6b | 0x112bd14 | 0x22cbc0 | 2353 | 2491/2491 |
| 0x4e34320..0x4e34cdb | 0x1301f18 | 0x37ca24 | 2361 | 2491/2491 |
| 0x4e34ce0..0x4e3569b | 0x1301f6c | 0x37ca64 | 2358 | 2491/2491 |

The [old probe](../RE-009-i3910-storage-exchange-abci-hash-wave3/)
had 7083/7473 raw bytes equal with 35 four-byte masks per body. This
revision retains the old candidates and places the three existing windows
in fp-storage. Two source monomorphizations cover three distinct target
ranges. The two compact sites reuse one Rust body. No new extent, adapter,
table, or cleanup credit. No gate change.

The old diagnostic substituted 55 bytes of padded text. At 0x269a9b2 the
pointer is 0x5f41d3. The store at 0x269a9be is 0x37, twice 27 plus one.
The next literal begins at 0x5f41ee. As in the
[state diagnostic](../RE-009-node115-abci-diagnostic-placement/), Rust
`format_args!` with just the 27-byte message produces that second word.
The [probe patch](probe.patch) uses the repository's LimitedDisplay and
Quoted adapters, a lazy String, a recursive reduction result and the real
locked tikv-jemallocator. The label, message, height and elapsed adapters
reproduce the respective 19, 120, 120 and 120-byte FDEs outside their own
1, 5, 5 and 5 linker fields in both address families. Those fields remain
unplaced in this check.

The old probe's LSDA differed in the cleanup call-site coverage
(`d212510000a3130a` versus `d2123f000091131c`). The revised Rust build
matches the entire 60-byte prefix through the type table base at each
listed LSDA and the FDE instruction stream after augmentation, excluding
trailing zero padding. The target CIE is 0x103d604 and personality slot
0x64efa28 resolves to 0x5cad7b0. Full unwind-section placement remains open.

## Placement and controls

[check.py](check.py) selects the compiled STT_FUNC by its first shifted
field at +41 (0x7c0 or 0x1330). It checks both FDEs and every retained
.rela.text entry against the original field census. Each PC32, PLT32 or
GOTPCREL field uses the assigned VA plus addend minus section bias minus
field VA. A section-relative symbol has bias equal to addend plus four.
The assignments come from outside the three bodies.

* Sibling FDEs 0x26a2810 and 0x4e4a960 reference the same warning template
  at 0x43df63. Their first formatter fields at 0x26a2a5e and 0x4e4ab1c
  select the two sets of five display methods. The timestamp literals at
  0x5f41bd and 0x91872a are followed immediately by the exchange message.
  The probe compares both literals, the template and four float constants.
  The siblings supply the clock, output, cleanup and Once bindings too.
  Both lazy objects use +8 for the string view and +24 for the Once state.
  The Once vtable headers and source Location agree. Method addresses are
  recorded separately.
* Unique GOT slots reference 0x6355830, 0x141a250 and 0x141e264.
  Two internal reduction references confirm 0x64df500. Cleanup uses the
  [lower](../RE-009-i3910-a-root-release/) and
  [upper](../RE-009-i3910-upper-root-drops/) root drops and the previously
  registered reduction twins. These are observed bindings, including
  prior work that used the builders to identify cleanup.
* FDE lengths 4668 and 4612 and five consecutive 40-byte table references
  select launchers 0x2b7f5b0 and 0x54423c0. Each has 45 distinct referenced
  tables in the first 1650 bytes. At each index the size, alignment and
  presence of drop glue agree. All 28 non-null drops differ in address.
  Exactly 18 indices differ in both +24 and +32 methods. This compares
  table order in memory, without assuming the same type or slot ordering.

[comparison.json](comparison.json) retains unplaced bytes, difference
offsets, the references, compiler relocations, unwind bytes and adapter
controls. Table rows are displacement VA, table VA, size, alignment, drop,
visitor and constructor. [placed.bin](placed.bin) contains only placed
compiler output. Each binding shifted by one fails raw comparison, as do
both shifted bounds per target. Distinct scratch source paths shifted the
template's linked displacement despite identical placed output. Using a
common source path and independent output trees reproduced the complete
record twice. No whole probe ELF equality is claimed.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3 and rustc 1.95.0
(59807616e, LLVM 22.1.2). The [build](build.sh) uses the lower root Cargo
lockfile offline, checked overflow, opt-level 3, 256 codegen units and
ThinLTO. No probe or captured image is run. See [offline.log](offline.log).

```sh
d=research/work-items/RE-009-i3910-hash-builder-placement
bash "$d/build.sh"
python3 -B "$d/check.py" a
python3 -B "$d/check.py" b
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_storage_exchange_abci_hash_wave3_115 tests.test_abci_reduction_placement_115
```

To refresh, use `--write` with tree a, then `--register` with tree b and
`make catalogue`. The builder probe still models the exchange layout,
clock, label initialization, output, dispatch and reduction with partial
types or stand-ins. The placed caller does not establish callee semantics,
native linking, all data, or a storage denominator. Next compare the
18 differing visitor/constructor pairs and trace their slot assignments.

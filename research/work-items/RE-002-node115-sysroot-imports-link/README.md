# RE-002 · External calls in the remaining Rust sysroot functions

The target is Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The input registry is from `725a13736b03a618c3ad19411367657d82684c84`.

## Question and result

Which compiler calls and GOT accesses can we place using evidence outside
the caller group? Start with the [residual census](../RE-002-node115-sysroot-residual-census/)
and exclude every interval already upgraded or assigned to another build.
After the [peer experiment](../RE-002-node115-sysroot-peer-relocations/),
1,203 of its original 3,221 functions still have unlinked input in the registry.
The 52 unique bindings predict all 8,187 selected four-byte displacements.
These increase the number of equal bytes from 1,133,406 to 1,165,507 across
1,185,047 bytes. No function is registered a second time.

| Existing group | Fully equal now | Improved with fields still open |
| --- | ---: | ---: |
| core | 99 | 456 |
| alloc | 22 | 467 |
| std | 0 | 26 |
| Total | 121 | 949 |

The 121 full functions account for 63,585 bytes. The [raw report](linked-comparison.json)
also lists the 133 untouched IDs, which have no eligible binding. The active
[placed bytes](linked-code.bin) retain the compiler input at every unresolved
field. The remaining 5,215 relocations consist of 2,792 PC32, 1,865 PLT32,
537 GOTPCREL, 20 TPOFF32 and one GOTTPOFF. Only the surviving fields and the
original named TLS relaxation are available to the separate masked comparison.
There are still 19,540 unequal bytes in these 949 functions.

## Independent inputs

* Read the symbol table and relocations in 439 post-ThinLTO objects produced
  by the six rounds of Rust 1.95.0 census harnesses. The contributing objects
  span 170 of the 172 harnesses. [The export](external-symbols.json) records
  each object hash, function section index and all eligible external symbol
  names by the original census row. Check all 3,221 section byte strings,
  offsets, relocation kinds and addends. The candidate set is restricted to
  undefined zero-valued NOTYPE symbols, kinds 4 and 9, addend −4, and four
  compiler zeroes. The extraction step takes no captured executable input.
* Reuse the separate [allocator and error-handler proof](../RE-002-node115-btree-iterator-fields/)
  and [sysroot resolver](../RE-002-node115-sysroot-call-link/). The former
  reconstructs the allocation wrappers and unwind PLT entry. The latter
  verifies external compiler sections and identifies GOT slots via ELF
  dynamic symbols and relative relocations. Reject reference functions
  inside the measured set. Require one destination per symbol and kind.
  The [binding table](bindings.json) retains the evidence and 630 unresolved
  name and kind pairs. The most frequent resolved symbols are
  `_rjem_sdallocx` (1,616), `memcpy` (1,234) and `memmove` (826).
* Build all proposals before comparing the measured callers. Write a signed
  little-endian dword equal to the independently resolved destination minus
  the field address minus four. Require exact FDE bounds and compare every
  emitted byte. Any failed prediction stops the replay. Corrupt all resolved
  fields together and require the surviving masks to reject each body.
  The [independent test](../../../tests/test_sysroot_import_placements_115.py)
  reconstructs each field from the export, rejects a single bad field per
  body and checks every [archived row](previous.json).

The original stand-in type qualifications still apply. The evidence concerns
the emitted code in the stated intervals. It does not establish generic type
identity, the complete graph of callees, unwind bytes or which shared library
build the original host used. Full dependency and node identity remain open.

## Replay

Use the repository at this change, authenticated artifacts, the original
census build prerequisites and the locked offline Cargo cache. The original
build script cleans each selected harness target before building it. An
existing set of the same objects can be supplied with `--rsc`. The allocator
wrapper accepts an existing collections build through `--deps`. Otherwise the
replay builds it in temporary storage. The [offline log](offline.log) also
records three fresh locked builds with 18 matching object hashes across 351
compiler sections. The remaining objects were checked from prior builds.

```bash
p=research/work-items/RE-002-node115-sysroot-imports-link
c=research/work-items/RE-002-node115-sysroot-residual-census
mkdir -p work/externals
git show 725a13736b03a618c3ad19411367657d82684c84:research/byte-windows.json >work/externals/base.json
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
bash "$c/build.sh"
python3 -B "$p/rebuild.py" --registry work/externals/base.json --rsc work/rsc
python3 -B -m pytest -q tests/test_sysroot_{import_placements,residual_census}_115.py
```

The Rust probes and libraries retain the licenses documented by their
respective census packets. No captured executable was run.

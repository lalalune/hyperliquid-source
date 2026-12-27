# RE-001 #3906 — How does the 96-byte row promotion consume its deque?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source baseline is `540456efba8cb704a9b9614bd9c6be8e1917f581`.
The overlap check also covers `8707c1e5ddce4c6bedd22ad23cd6d958c9df8bab`.
All addresses are ELF virtual addresses. The node was only read as data.

## Result

The new code interval is **[0x236f6f0, 0x236fc62)**. It belongs to
`rust-alloc`. Six complete comparisons support the inference.

| Function | Rust operation | Bytes | Raw equal | Equal outside fields | Fields | New code |
|---|---|---:|---:|---:|---:|---|
| 0x236f6f0 | Vec::from_iter from VecDeque::IntoIter | 1394 | 1320 | 1314 | 20 | yes |
| 0x24b2fa0 | Drop a slice of rows | 276 | 249 | 248 | 7 | no |
| 0x24b26a0 | Drop one row on the slice cleanup path | 196 | 177 | 176 | 5 | no |
| 0x2307ca0 | Drop in place for Vec of rows | 94 | 79 | 78 | 4 | no |
| 0x2324770 | Vec::drop for these rows | 292 | 266 | 264 | 7 | no |
| 0x2307770 | Drop one row on the vector cleanup path | 196 | 178 | 176 | 5 | no |

[The comparison](census.json) records every compiler symbol, raw difference,
operand, destination, FDE, CFI and LSDA. The collector in [bodies.bin](bodies.bin)
is an unmodified ET_REL STT_FUNC after ThinLTO. Only four-byte PLT32 and
GOTPCREL fields from the object receive relocation treatment. Each has
addend -4. The verifier checks its opcode and target separately, including
the GOT resolutions and the PLT import for `_Unwind_Resume`. The caller
search checks direct E8/E9 candidates across all of .text and re-decodes
from each enclosing FDE. It finds one call at 0x23a13dc in 0x23a13b0.
No other full FDE agrees outside the collector fields. Indirect users remain
unknown.

## What the compiler and node show

At 0x236f700 the iterator length comes from +24. The collector checks the
96-byte allocation size against the maximum count 0x155555555555555,
uses the aligned empty pointer 8 for zero rows and moves each physical
segment to a single vector in iteration order. The second loop copies up to
four rows per unrolled iteration. Sorting and duplicate removal occur
later in the B-tree promotion. Six sites call the same slice cleanup
at 0x24b2fa0. On the unwind path through 0x236fb9b, the capacity load
at 0x236fbac follows the nonzero-length branch. After calls to the slice
cleanup, 0x236fbfb and 0x236fc34 reload capacity before the free.

[consumers.rs](consumers.rs) instantiates the standard collection code.
It uses the repository's MIT L1Map implementation, the allocator model
from RE-002-node115-alloc-ring-row-units and the N88 layout with walk
consumers from RE-001-foundation-collect-closure. The map starts at +64
in each outer row. Both row cleanups charge 112 bytes per nested deque
element. The concrete type names and interior payload semantics remain
inferred. The witnesses constrain offsets, sizes and drop behavior.

Two controls distinguish compiler context and layout.

* Omitting the separate `VecDeque::as_slices` consumer yields a 1403-byte
  collector. Its cleanup retains capacity in rbp across the calls.
  The CFI and LSDA also change. The archive keeps this entire negative
  result. No compiler instruction, register or branch is normalized.
* Moving the nested map to row offset +56 keeps the 96-byte stride,
  collector and 94-byte drop wrapper unchanged. It introduces two
  unequal bytes each in the slice and vector drop loops and seven in each
  row cleanup. This is why the collector alone cannot identify the offset.

The compiler emits 180-byte slice and 288-byte vector cleanup helpers
alongside the matching collector. Their bytes are preserved under
`local_helpers`. Separate support builds expose both 276- and 94-byte
versions using the same source layout. These compare completely,
including both downstream row cleanups and the 292-byte Vec::drop.
The two nested drop targets 0x24822a0 and 0x24fd330 have fixed roles and
FDE boundaries. This packet does not rebuild their bodies. No single
link, whole-program equivalence, first-party credit or milestone follows.

## Unwind data

All six CFI programs and exception tables compare exactly. [placement.py](placement.py)
uses the approach of RE-002-node115-unwind-data-windows for two available
pairs. [unwind.bin](unwind.bin) contains 252 bytes, with 228 compiler
bytes and **24 computed link bytes**. The four intervals compare raw
with no dynamic relocations or masks.

| Owner | Dependency | .eh_frame | Bytes | .gcc_except_table | Bytes |
|---|---|---|---:|---|---:|
| 0x236f6f0 | rust-alloc | 0x10fdc84 | 72 | 0x2137f8 | 64 |
| 0x24b2fa0 | rust-core | 0x1116224 | 76 | 0x2210d4 | 40 |

The link layout is an explicit input. At FDE offsets +4, +8 and +17
the verifier computes the CIE back-reference, code start and LSDA
displacements from declared addresses. The CIE at 0x103d604 is checked
and receives no credit. LSDA placement comes from the observed link,
so matching the pointer alone is insufficient. The two complete
exception tables are unmodified object sections and checked separately.
[placement.json](placement.json) includes original and placed field values.
Existing registrations exclude the other four pairs.

## Reproduction

From the repository root on x86-64 Linux, use rustc 1.95.0
(`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2), Python
3.12.3, pyelftools 0.33 and Capstone 5.0.7. The input
`src/node115-base/src/l1_map.rs` has SHA-256
`58b0a77b87d5cbdcbfb3f8f8412b5c1dbb7eebf6d69278c8fc775e26cd9a41e4`.
[build.sh](build.sh) uses rustc directly with the sysroot. It has no
Cargo dependencies or lockfile. The collector uses three codegen units
and inline threshold 225. Cleanup builds use four units, threshold 225
for slices or 300 for vectors, and the same allocator in a module.
These are reproducible probe choices. The node's original build flags
remain unknown.

```sh
p=research/work-items/RE-001-foundation-deque-promote-96
d=$(mktemp -d "$PWD/work/promote-96.XXXXXXXX")
export PYTHONDONTWRITEBYTECODE=1
bash "$p/build.sh" "$d"
python3 "$p/census.py" --objects "$d" --delta "$d/rows.json"
python3 "$p/placement.py" --delta "$d/data-rows.json"
python3 tests/test_foundation_deque_promote_96_115.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two independent build directories agree on all 25 crate objects per
pass. [Four Rust tests](rusttest.log) exercise wrapping, both iterator
ends, capacity overflow, nested allocation identity, sorting and
duplicates. Only independently compiled tests run. [Offline comparison](offline.log)
rejects 19,584 single-bit code mutations, 48 redirects and 24 boundary
changes. [Placement checks](placement.log) reject 2,016 data mutations
and eight shifts. The next question is whether a single crate arrangement
can reproduce the collector and both matching cleanup callees together.

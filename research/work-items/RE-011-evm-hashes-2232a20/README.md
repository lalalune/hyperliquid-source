# RE-011 #3918 | MessagePack block hash pair iterators

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 0f59cc70e9. EVM caller scope. All three are vendored-crates
dependencies, consistent with RE-001-node115-fde-residual-ledger.
No first-party credit or gate request.

## Observations

ELF VAs, exclusive ends from .eh_frame. The .text E8/E9 scan found
one direct call each. The checks require an instruction boundary and
enclosing FDE at each caller. See RE-011-evm-state-rmp-275dbc0 and
RE-011-evm-hyper-rmp-434af20 for the surrounding field writers.

| Parent | Call | FDE | Raw equal | Outside relocations |
|---|---|---|---|---|
| 0x275dbc0 | 0x275ddba | 0x2232a20..0x22330d0 | 1599/1712 | 1584/1584 |
| 0x434af20 | 0x434b185 | 0x412be10..0x412c4c0 | 1593/1712 | 1584/1584 |
| 0x518d280 | 0x518d4ab | 0x52ad800..0x52adfda | 1884/2010 | 1874/1874 |

The callers put an iterator address in rdx. At +0x1a, +0x1a and
+0x17 respectively the readers compare its first word to two using
64, 32 and 64 bits. That selects two slice lengths in 64-byte units
or the count at +0x40. The third reader inlines more of the pair
writer. The tree calls go to 0x2385f70, 0x37c3120 and 0x513ee80.
The fixed-width value calls include 0x298bad0, 0x3d40650 and
0x4e2d940 from RE-011-evm-fixed-rmp-3d40650.

## Implementation and comparison

pair.rs adapts the MIT iterator model of RE-004-node115-perp-asset-writers.
The proposed block hashes are a BTreeMap or VecDeque of U256 and B256.
Serde collect_seq writes a sequence of pairs. The extra fields on State
only drive monomorphization. No enclosing State layout is claimed.
The unmodified dependency build loaded config before the 128-byte
allocation, leaving 155, 157 and 252 unequal unmasked bytes in earlier
equal-size probes. In a temporary copy of MIT rmp-serde 1.3.0,
census.py adds inline(always) on UnknownLengthCompound::from without
moving source lines. This yields the observed allocation and load order.
This choice and the three profiles are experimental, with no claim of
recovering private attributes or exact compiler options.

Three distinct STT_FUNC bodies. Zero raw-equal, three relocation-qualified,
zero unmatched in this sample. 5076/5434 raw bytes agree. Only 98
four-byte PLT32, PC32 and GOTPCREL fields with addend -4 are masked.
5042/5042 remaining bytes agree. Symbol bindings are bijective within
each body. census.json preserves original text, all operand records,
target destinations, helper extents and data. Each of eight literal
references per body matches, including the error text, format bytes,
two vtables and two panic Locations. The vtable slots and Location
paths are resolved separately via object and target relocations. The
84-byte FDEs match outside CIE, initial PC and LSDA references.
The 36-byte LSDA comparisons are exact. Helper extents and vtable
bindings do not establish recursive code identity. In particular the
Debug slot at 0x649f948 resolves to 0x4eff3b0, registered elsewhere
as a serde Expected formatter. The role here follows the compiled
vtable. Shared bodies and exact dependency versions remain open.

## Reproduce

Linux x86-64, Python 3.12, pyelftools, Capstone, Cargo and rustc
1.95.0. From repository root with both locked dependency sets cached
and work/ available, run

~~~sh
D=research/work-items/RE-011-evm-hashes-2232a20
python3 -B "$D/census.py" >work/hashes.log
cmp "$D/offline.log" work/hashes.log
(cd "$D" && sha256sum -c MANIFEST.sha256)
~~~

The exact invocations are in build and compile_pairs. Two fresh builds
use cargo +1.95.0 build --release --offline --locked -j5 for evm_ser
from RE-011-node115-evm-block-writers/harness and tikv-jemallocator
from RE-011-i3918-evm-logdata-drops-raw-equal-115. The source paths
for ruint and rmp-serde are remapped to the two target Location paths.
Rust 2021, opt level 3, overflow checks on, ThinLTO, import limit 80.
Codegen units and inline thresholds in table order are 16/180, 4/225
and 4/310. Only the last enables extra_pair. Only independent tests run.
They cover empty, split ring, tree order, 15/16 count transition,
binary pair widths and truncated sinks. offline.log also records shifted
caller, length, opcode and missing or duplicate relocation controls.

No original node execution.
Final layout, indirect callers, CIE contents and whole-component
denominator remain open.

Replay preserves the raw names. Across checkout roots the first
formatting vtable changed from anonymous constant 9 to 8 and the CIE
displacement moved from 0x24 to 0x78. replay permits bijective anonymous
symbol renaming and the hash, promotion and validated CIE-reference
differences in RE-011-evm-fixed-rmp-3d40650. Data, CFI programs,
relocation offsets, target VAs and complete compiled text must agree.

## Debug slot follow-up

The local pair object initially emitted a 21-byte implementation with
a GOT tail call to Formatter::write_str. The independent debug.rs
build with saved ThinLTO objects instead emits the full 25-byte
core::fmt::Error Debug method. formatter.py follows the target
R_X86_64_RELATIVE slots at 0x6443ed0, 0x6487740 and 0x649f948 to
0x294a510, 0x430b290 and 0x4eff3b0. All three full FDEs agree outside
one PC32 field at +14, with 21/25 raw and 21/21 unmasked each. The
referenced five bytes spell Error in all three. A case change fails.
These registered callees receive no credit again. This establishes a
use of each routine without asserting a unique source-level owner.
The final jump through the formatter sink at +0x18 is still indirect.
Next compare the StackString methods from the other vtable.

~~~sh
python3 -B "$D/formatter.py" > work/formatter.log
cmp "$D/formatter.log" work/formatter.log
~~~

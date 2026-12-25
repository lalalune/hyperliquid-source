# RE-009 #3910 · Independent placement of the two L4 snapshot selectors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This is an offline comparison. Neither the captured ELF nor the probe executable ran.

## Question and result

Can the two Rust snapshot conversions predict all 21 operands without
reading those operands from the target? Both complete bodies match. The
421-byte conversion creates 208-byte rows and the 609-byte conversion
reuses 200-byte input slots. Their projection callbacks copy 176 and 168
bytes respectively in the observed L4 paths.

| #115 interval, end excluded | File offset | Raw Rust | Independent tikv probe | Fields | Placed | FDE | LSDA |
|---|---:|---:|---:|---:|---:|---:|---:|
| `0x22b6070..0x22b6215` | 0 | 386/421 | 385/421 | 10 | 421/421 | 76/76 | 48/48 |
| `0x22b6220..0x22b6481` | 421 | 571/609 | 571/609 | 11 | 609/609 | 84/84 | 68/68 |

The two raw compiler sections match 957 of 1,030 bytes, including
946 of 946 outside the 84 relocation bytes. No mask remains after placement.
The 11 bytes of inter-function alignment are outside both windows.
[placed.bin](placed.bin) concatenates only predicted compiler bodies.
[records.json](records.json) stores raw and final comparisons, offsets,
symbol names, destinations, call sites, exception rows and helper candidates.
The shared 32-byte CIE is counted once.

## Code and placement evidence

The [conversion harness](../RE-009-i3910-storage-dec24-snapshot-convert/harness/conv.rs)
from upstream `3ec973d625a1aced38545d4d46000651ed099323` produces **both**
functions in one Rust 1.95.0 build. Replay checks ET_REL function extents
and the two previously recorded raw sections, including the
[in-place result](../RE-009-i3910-storage-dec24-snapshot-inplace/README.md).
A [separate tikv-jemallocator build](../RE-009-i3910-selector-pair/README.md)
checks the same instruction layouts, field offsets, relocation kinds and
roles. In particular, the zero-dependency shim's `malloc` plays the role of
`_rjem_malloc` at offset 134 in the tikv build. This is an explicit ABI
substitution. Both models agree byte for byte after placement.

Both complete text bodies, both FDEs and both exception tables are hidden
together in two separate passes, filled with 00 and a5. Parsing supplies
their locations for exclusion. The selector entries are inputs. Binding
uses the remaining FDEs and disjoint witnesses. The script never uses the
older packet's target bindings to choose destinations. For each compiler
relocation it writes the signed displacement `destination + addend - field_va`
with addend −4. The following independent checks fix the destinations.

| Role | Destination | Disjoint evidence |
|---|---|---|
| fold | `0x2702d20` | Only 403-byte FDE matching the fold outside its compiler fields |
| input iterator drop | `0x2829d50` | Both fold calls at +0x156 and +0x180 select one of two candidates |
| prefix and destination guards | `0x2778e10`, `0x2305a10` | Unique 143- and 199-byte helper shapes |
| record drop | `0x277fc00` | Two prefix guard calls and two input iterator calls select one of 13 |
| output vector drop | `0x22fd4f0` | Both 176-byte L4 paths call this copy at worker offset +0x754 among eight candidates |
| reserve | `0x231e050` | Both 367-byte serializers at `0x22b8590` and `0x22b8c90` call this copy at +0x139 among 35 candidates. A separately linked body confirms all 142 bytes |
| allocation, error, panic | `0x64df480`, `0x64df498`, `0x64df4c0` | Unique RELATIVE slots for three separately linked library bodies |
| memcpy, resume | `0x64df508`, `0x63f0a50` | Named GLOB_DAT and the PLT stub for the named JUMP_SLOT |

Helper shape searches exclude only the earlier Rust build's reported
relocation bytes. They supply disjoint evidence and give no extra helper
coverage. The FDEs at `0x10eb130` and `0x10eb17c` come from the unwind
header. Subtracting the compiler table lengths from the following worker's
`0x209184` predicts LSDA addresses `0x209140` and `0x209110`. Only the
CIE at `0x103d604` matches with the independently verified Rust personality
slot. The comparison includes the full CFI programs, table padding, 16
exception rows, 26 call sites and the action landing pads.

## Shared ownership and limits

Upstream registers both selectors as Storage. Their **observed direct
consumers are Info API**. Dispatchers `0x273bb10` and `0x273bd20` use
`info_server/src/save_l4_snapshots.rs` line 51, columns 80 and 45.
They pass copy callbacks through a third stack argument to workers
`0x22b6490`, `0x22b7d50` (176 bytes) and `0x22b7510`, `0x22b6cd0`
(168 bytes). Each worker passes the callback in RCX at three sites.
Those 12 instructions exhaust the whole-text E8/E9 scan to both entries.
No dynamic RELATIVE pointer names either entry. Replay verifies all six
registered Info API caller extents and hashes. Indirect consumers and
original source-module ownership remain open.

Count each registered body once. The earlier selector packet's Info API
attribution describes the call path. Storage registration describes the
existing accounting choice. This placement adds no distinct function bytes
and establishes no exclusive component ownership, original type names,
runtime behavior, recursive helper equivalence or whole-node build.

## Reproduction and controls

From the repository root with the recorded inputs, x86-64 Linux Rust
1.95.0, GNU objdump and Python 3, run

```sh
python3 -B research/work-items/RE-009-i3910-selector-place/replay.py
(cd research/work-items/RE-009-i3910-selector-place && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records a generation run with `--record` followed by
a fresh comparison run on Boat 09. Its isolated projection used the upstream
conversion inputs above, the earlier selector packet, and the #115 tools,
registry and linked witnesses from `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The two predictions must agree before comparison. The comparator rejects
a low-bit change at each byte in text, CIE, FDEs and LSDAs after digest
verification. Ninety wrong bindings fail, including every alternate matching
helper copy at each ambiguous operand and one other symbol per field.

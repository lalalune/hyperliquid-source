# RE-007 #3916 · Signed clearinghouse and user window splits

Component `risk`, Linux x86-64 node #115. The pinned `artifacts/node/115/hl-node`
has SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence baseline `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
This packet asks whether one Rust specialization can explain both complete
functions, including the distinct call destinations hidden by relocation masks.
All addresses are unrebased ELF VAs. Ends are exclusive.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) records three passing Rust tests, two
repeated object builds, source controls, the unplaced comparison and the
placement replay on Linux x86-64. Only the Rust test executable runs.

Proof of change: The [previous split probe](../RE-007-risk-spot-split/)
reproduces its 1,631-byte miss with 20 fields including an extra
`_rjem_sdallocx`. [split.rs](split.rs) produces the exact 1,572-byte extent
twice from a single shared specialization. Both parent ranges are zeroed
in the replay's in-memory image while it selects all 38 destinations.
[placed.bin](placed.bin) matches all 3,144 bytes without masks.

Runtime logs: [offline.log](offline.log) includes raw parent bytes, caller
instructions and rejected corruptions. [records.json](records.json) contains
the FDE and file coordinates, symbols, unplaced offsets in [bodies.bin](bodies.bin),
masks, effective destinations, literal and source-location contents,
comparison metrics and unwind records.

| Range | FDE | Before placement | Outside RELA | Placed |
|---|---|---:|---:|---:|
| `0x3ceb880..0x3cebea4` | `0x124fcd4` | 1,500/1,572 | 1,496/1,496 | 1,572/1,572 |
| `0x3cebeb0..0x3cec4d4` | `0x124fd28` | 1,500/1,572 | 1,496/1,496 | 1,572/1,572 |

## Observations and inference

The three calls put a 32-byte stack destination in RDI, a mutable map
pointer in RSI and a pointer to the spilled 32-bit bound in RDX. Calls
`0x3bfa13e` and `0x44732d1` pass the fields at `+0x4d0` and `+0x2f8` to
the first function. The per-user caller at `0x3674a60` passes its own
argument to the second. Each drops the residual map, then copies the two
16-byte result halves back to the same field.

The sentinel test uses signed negation overflow on word zero. The tree
path splits the map at `+8` and stores the lower count at `+24`. Two
unsigned comparisons against 31 at offsets 350 and 802 independently
decide conversion. The ring path checks the first key in the second slice
at offset 231. Both binary searches use signed comparisons, with `cmovl`
at offsets 274 and 530 and `setl` at 298 and 553. The cut is stored at
`+24` by offset 1362. The returned ring has head zero and 24-byte rows.

The Rust interpretation keeps keys strictly below the bound in the input,
returns the inclusive suffix and converts either tree with fewer than
32 entries to a ring. Placing both conversions after the representation
match, taking the split function directly and keeping `BTreeMap::append`
and two `FromIterator` consumers live permits the same ThinLTO build to
match the parent and helpers. This adapts the MIT
[history specialization](../RE-009-node115-abci-history-split-search/)
to signed keys and two opaque 64-bit words. The extra consumers select a
compilation context. They are not inferred caller actions.

## Independent parent placements

Each of 19 unmodified compiler fields is a four-byte PC32, PLT32 or
GOTPCREL with addend −4. The replay calculates `S + A − P` from the
following bindings before restoring either parent. The rules were chosen
after inspecting the target. This is a repeatable prediction using
outside evidence, not a blind recovery of the original link.

* The tree split `0x3536a70` and count helper `0x35357f0` each match a
  unique complete FDE outside these parents after excluding their own RELAs.
  All three callers independently drain through `0x390e190`.
* The [volume writer](../RE-004-i3913-volume-writer-window-shapes/) calls
  the aggregate and user entry functions at `0x448a168` and `0x4489ee9`.
  Their calls at `0x3cd2e97` and `0x3cd62f7` select `0x3dd4200` and
  `0x3db76c0`, the two matching collectors. Each split uses its own twice.
* Of 61 matching 171-byte drop bodies, 20 call the shared drain. The
  `+0x4d0` cleanup at `0x3d13379` selects `0x3cefdb0`. Among those 20,
  only `0x3ceff80` has no other decoded E8/E9 reference or RELATIVE
  pointer outside the erased ranges. Selecting it for the user is an
  inference about a private copy. Other indirect references are possible.
* Three other splits at `0x3bed8a0`, `0x3cec4e0` and `0x3cecbf0` agree
  on `0x7bc540` (bounds message), `0x6478190` (VecDeque 2539:9) and
  `0x646eba8` (BTreeMap 1569:44). Object strings and both Location paths,
  lengths, lines and columns agree after the compiler path remap.
* The [external bindings](../RE-002-node115-thinlto-external-slots-link/)
  identify the remaining slots. The replay checks dynamic imports for
  `memcpy` and `memmove`, the `_Unwind_Resume` PLT jump, allocator
  RELATIVEs and Rust failure destinations.

The nine shared Rust helper shapes cover eleven already registered
foundation FDEs. In addition to the above, the tree uses merge `0x3534b60`
and left steal `0x3526430`. The collectors use reserve `0x43bd910` and
growth `0x43bd550`. Across the eleven ranges, 6,678/7,092 bytes match raw,
6,676/6,676 outside 104 RELAs. Nested operands use observed destinations
checked against the exact object symbols and bodies, data or imports.
Only the two parents receive new placement comparisons. Across all 13
FDEs, CIE, CFA, personality and decoded LSDA contents agree after resolving
unwind pointers. Each parent has eight call sites and 57 parsed LSDA bytes.

## Reproduce

From the repository root use Rust 1.95.0 (LLVM 22.1.2), Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.32. The runner uses the locked vendored
`tikv-jemallocator` 0.6.0 graph, release, checked overflow, Rust 2024,
`-O -Clto=thin -Ccodegen-units=8 --emit=obj`. The initial local sysroot
path differed, so `--remap-path-prefix` maps the installed rust-src root
to `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860`. ThinLTO symbol
suffixes are dropped only for reporting after full-name resolution.

```sh
p=research/work-items/RE-007-risk-split-115
mkdir -p work
bash "$p/run.sh" > work/spot-split-check.log
cmp "$p/offline.log" work/spot-split-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Controls and remaining limits

[cases.rs](cases.rs) checks all 239 individual map splits with a recorded
cutoff in the existing [new-day](../RE-008-node115-begin-block-new-day/)
and [user-window](../RE-008-node115-begin-block-user-windows/) fixtures.
It also tests 456 signed ring splits across physical heads, including
duplicate keys and both i32 limits, plus 64 independent tree size pairs.
No captured code is run and no fixtures are regenerated.

For each parent one bit is flipped in every byte. Only the 76 relocation
bytes survive the masked comparison and none survive placement. All 19
destination shifts, three substitutions of the sibling collector or drop,
and both one-byte range shifts fail. Unsigned keys, inclusive partitioning
and omitting suffix conversion produce 1,594, 1,613 and 1,256 bytes.
Changing the conversion threshold to 31 alters offsets 353 and 805.
An array of two words matches the parent but misses the tree split and
collector at 2,219 vs 2,200 and 673 vs 625 bytes. The pair is a stronger
layout model. Its original type and names remain unknown.

No gate change is requested. Final linker layout, original build flags,
allocation failure behavior, runtime symbol binding and whole-component
identity remain open. No vtable operand was observed in these two bodies.
Next connect the verified split implementation to the existing caller
probes and compare the combined caller and callee objects.

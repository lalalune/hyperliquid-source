# RE-010 #3920 · Link the DEX guard and cap updates to the same error path

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component dex-registry. Reference cf58df915d (cap-tree Git tree
`971f48648224a449fe8107565c7c9865e99410cd`) and the MIT projections in
[cap-tree](../RE-010-dex-cap-tree/), [cap-apply](../RE-010-dex-cap-apply/)
and [approval-guard](../RE-010-dex-approval-guard/). The compiler sysroot
retains Rust's MIT or Apache-2.0 terms. All coordinates are linked ELF
VAs with exclusive ends. No registration, ownership or gate changes.

## Reproduce

From the repository root on Linux x86-64, use Python 3.12, pyelftools
0.33, the cap-tree args prerequisites and rustc 1.95.0
(59807616e1fa2540724bfbac14d7976d7e4a3860). The two locked public
dependency probes below need a populated Cargo cache. The error probe
uses repository vendors. All compilation is offline. The Rust link
products, node and visor are never run.

~~~sh
p=research/work-items/RE-010-dex-panic
export CARGO_BUILD_JOBS=5 CARGO_NET_OFFLINE=true
python3 -Bu "$p/replay.py" work/d9 >work/dex-panic.log
cmp "$p/offline.log" work/dex-panic.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~

The cache can be another directory directly under work. See the locked
[time](../RE-007-node115-dex-registry-time-gate/probe/) and
[primitive types](../RE-002-node115-primitive-types-link/probe/) probes.
[Replay](replay.py) repeats four driver links in fresh directories, with the
same 418-variant support rlib per round. Flags include opt-level 3,
checked overflow, 16 CGUs and edition 2021 for support and edition 2024
with ThinLTO and save-temps for the drivers. All reuse the
cap-tree args build's support rlib. All add the shared House projection,
use local bindings for the mutable lookup, and inline find. The control and first joint link use 16
driver CGUs and set LLVM import-instr-limit to 57. The two map links use 70 with seven driver CGUs. Function pointers retain the two consumers
of the approval map. The control keeps lookup inline in the driver.
The joint build puts Entries, find, lookup and the second consumer
in a separate edition 2024 tables rlib with three CGUs, embedded bitcode,
opt-level 3 and checked overflow. The method is public, with no inline
attribute. The layouts, codegen options and Cell aliasing are hypotheses.
No original crate boundaries inferred.

## Evidence

[Records](records.json) preserve exact source bytes, target hashes,
FDEs, object and target frame bytes, LSDAs, masks, symbol names, data
and table slots. The [log](offline.log) lists VA, size, raw equal
bytes and field count for each traversal. The two 834-byte cap callers
0x2c44900 and 0x55a6f90 share one source body. Their +0x30d,
+0x324 and +0x33e displacement fields select result unwrap and the
two cleanup edges. The independent guard build checks 0x4527670
through 0x4527821, including the call at 0x2c20853 via 0x64e7a90
and corresponding guard fields +0x190 and +0x1ad.

* GOT 0x64df6a0 selects 0x1680c30. Its two formatter references
  reach 0x1687590 and 0x1687260. Its six-byte template comes from
  offset 697 in the pooled object section and matches 0x4304a5.
  GOT 0x64df6b8 then reaches panic_fmt at 0x1680e80.
* GOT 0x64df4c0 selects 0x1680cab. Its 36-byte message leads to
  0x1680e40 and 0x1680d00. The latter's landing pad leads to
  0x1680e23 then 0x1680c90 and back to 0x1680d00. The two panicking.rs
  Locations at 0x6407a38 and 0x6407a20 give 233:5 and 225:5.
* Both paths converge via 0x64e1f30 on 0x5c826c0. The backtrace
  shim at 0x5c78380 reaches 0x5c812d0. Its two table references
  at +58 and +108 decimal identify the payloads below. Both branches
  call 0x5c9b316 through 0x64ec640.

| Table | Size / align | Drop, then methods from +24 in order |
|---|---|---|
| 0x64c31c0 formatted | 32 / 8 | 0x5c743a0, 0x5ca5f50, 0x5caa170, 0x5caa0d0, 0x5cad600 |
| 0x64c3188 static | 16 / 8 | null, 0x5ca75c0, 0x5ca6200, 0x5ca61e0, 0x5ca61f0 |
| 0x64c30f8 String writer | 24 / 8 | 0x5c74660, 0x5ca92d0, 0x5ca91b0, 0x5cad2b0 |
| 0x64c4120 String Any | 24 / 8 | 0x5c74660, 0x5ca55e0 |
| 0x64c3e20 str reference Any | 16 / 8 | null, 0x5ca55f0 |

The formatted payload's take_box and get reference the writer and
String Any tables. The static pair reference the str Any table.
The returned type IDs at 0x454c30 and 0x4503e0 agree with the
[independent consumer comparison](../RE-002-node115-dep-rust-std-panic-proof/).
Method names follow the selected compiler symbols. Some definitions
are shared, including identical drop glue under a backtrace symbol.
The object table layouts and all 16 absolute slots agree with #115
RELATIVE records. One shared String destructor is counted once.

## Implementation and comparison

| Post-LTO object group | Distinct FDEs | Raw equal bytes | Outside RELA |
|---|---:|---:|---:|
| Both cap placements and shared error path | 7 | 2,794 / 3,009 | 2,773 / 2,773 |
| Panic and formatter traversal | 28 | 1,827 / 1,991 | 1,791 / 1,791 |
| Two approval searches | 2 | 796 / 820 | 796 / 796 |
| Approval guard | 1 | 394 / 433 | 393 / 393 |
| Two map drop placements | 2 | 327 / 342 | 326 / 326 |
| L1Error Display | 1 | 12,499 / 14,879 | 12,495 / 12,495 |
| Joint total | 41 | 18,637 / 21,474 | 18,574 / 18,574 |

Five raw-equal and 36 qualified only. All 37 matching control bodies retain the
same text and fields in the joint build. The panic traversal overlaps
the earlier args result at 0x1680500, 0x1680e80, 0x1687260 and
0x1687590. The other 24 bodies add 1,308/1,464 raw and 1,272/1,272
outside 48 fields to that path, including three raw matches. These
are shared dependencies. They do not add first-party DEX windows.

Only four-byte PC32, PLT32 and GOTPCREL fields with addend −4 are
excluded. Conditional placement uses the decoded target destinations
and verifies the symbol edges independently. Opcode damage and
missing fields fail. A redirected operand can pass the mask but fails
placement. Shifting a method address leaves the zero storage bytes
unchanged and fails the RELATIVE comparison. CIE, CFI and LSDA checks
reuse tree.unwind including its allowance for four bytes of terminal
CFI padding. The panic traversal has LSDAs at the FDEs starting at
0x1680d00, 0x5c812d0, 0x5caa0d0 and 0x5caa170.

## Guard, cap drops and exclusions

The joint guard reproduces the complete 433-byte unplaced guard from
the sibling packet. Its +0xbf and +0xe9 fields directly name the
243-byte tree and 577-byte deque definitions, respectively. Guard
and cap update share an object, a 43-byte message, a vtable at
0x648c5f8, an 842-byte error destructor at 0x44e0810 and the same
Debug implementation at 0x46ef6d0. The two clearinghouses.rs
Locations differ as expected at 11:29 and 17:33. The control guard
fails at 435 bytes with 0x78 rather than 0x88 bytes of stack space.
Its search calls are at different offsets. It receives no partial
credit. The separately compiled 433-byte guard reference contributes
no second window.

Both cap +0x330 fields name map cleanup. Its 171 bytes qualify at
0x2c8f590 and 0x562a860 with the same size-aware deallocator and
the same dying_next symbol as the respective caller. The cap and
cleanup twins are alternative placements of one definition each.
This is not a reproduced ELF layout. The complete comparison set has
eight additional unmatched target FDEs at these four call sites.

| Cap field | Object bytes | Lower target | Upper target |
|---|---:|---|---|
| +0x106 remove | 683 | 0x2dcd2b0 (750) | 0x4ddda90 (613) |
| +0x176 step wrapper | 5 | 0x2391270 (548) | 0x513c740 (548) |
| +0x202 insert | 940 | 0x2dc3ef0 (1085) | 0x4dd5560 (1085) |
| +0x2c7 dying_next | 675 | 0x2447830 (938) | 0x51da3a0 (938) |

The original joint link retains the full source and target digests for
these eight mismatches. The next two links change the import context.

## Map operations in the same build

In both seven-CGU drivers, the tables rlib calls an additional three-CGU
rlib for the large-map lookup. Its ordinary Rust function takes a
BTreeMap reference and a key and returns the borrowed result of get.
It uses the same opt-level, edition, checked overflow and embedded
bitcode as tables. With an import limit of 70 the 433-byte guard still
calls the exact tree and deque comparison symbols. The driver now
also retains the 1,085-byte insert and either removal. This is a
reproduction condition. It does not identify the original crate graph.

The only source change between these two links is the expression
producing the iterator over borrowed updates. The lower build uses
the iter method. The upper uses the equivalent explicit match on
the two representations from [iter.py](../RE-010-dex-cap-tree/iter.py).
Both yield the same 834-byte caller. Its +0x106 relocation names the
750-byte removal for the method form and the 613-byte removal for
the explicit form. Cross-placement fails on extent in both directions.

| Complete ELF VA | Link | Raw equal | Four-byte fields |
|---|---|---:|---:|
| 0x2dcd2b0 | lower | 726 / 750 | 6 |
| 0x4ddda90 | upper | 594 / 613 | 6 |
| 0x2dc3ef0 | both | 1,033 / 1,085 | 13 |
| 0x4dd5560 | both | 1,040 / 1,085 | 13 |

[Map traversal](maps.py) follows both +0x106 and +0x202 relocations
from the actual apply definition. It checks the complete object sections
against the ELF FDEs, validates each decoded field against the previous
cap-tree source hash and placement, and verifies data, GOT referents,
unwind and mutation controls. The two raw ring searches at 0x24c5280
and 0x57f47c0 each have a second object alias
in the build matching their removal. Each address counts once.
The 49 referenced data addresses per link include the map entry
Location at 64:17. Distinct target placements of a shared body do not
establish that the linker emitted both copies together.

| Selection including the original 41 | FDEs | Raw equal | Outside fields | Fields |
|---|---:|---:|---:|---:|
| Method | 63 | 34,522 / 38,334 | 34,422 / 34,422 | 978 |
| Explicit match | 63 | 34,530 / 38,337 | 34,425 / 34,425 | 978 |
| Union by target VA | 71 | 40,695 / 44,855 | 40,579 / 40,579 | 1,069 |

The union has seven raw and 64 qualified-only bodies. The 30 map
bodies already have separate comparisons in cap-tree. This evidence
connects them to the full error and approval paths. Each link has
11 additional mismatches including the cross-placed removal. Ten
remain in the union. The step wrappers and update iterators at
0x2391270/0x513c740 and 0x2447830/0x51da3a0 measure 5 versus 548 and
958 versus 938 bytes. The scalar iterators 0x24465c0/0x51db960 fail
even with equal 938-byte extents. The collection builders at
0x23a3e50/0x5158390 measure 658 versus 397 and the helpers at
0x24b9e30/0x57ee100 measure 270 versus 271. No partial credit for
mismatches. All four builds are alternate configurations.

## Error formatting and limits

The adapter at 0x46dd810 leads through GOT 0x64e28a0 to Display at
0x46ef710..0x46f312f. The joint build verifies the same source digest
and all 596 field offsets, widths, kinds, addends and destinations
as [display.json](../RE-010-dex-cap-tree/display.json). Its
[unplaced bytes](../RE-010-i3912-error-display-match/rebuilt.hex)
and the 418-entry dispatch table agree with that comparison. A shift
of any single destination fails placement. The original source probes
use partial payload models. Matching the Display dispatch does not
qualify all 26 formatter implementations in this configuration.

The allocator, reserve at 0x5c7f850, allocation failure, panic hook, formatter pad,
external imports and runtime unwind behavior remain outside this
comparison. The [hook and TLS packet](../RE-002-node115-elf-panic-tls/)
measures the hook separately. Next test whether retaining the scalar iterator destructor
can preserve both removal shapes and also reproduce dying_next. No whole-component denominator inferred.

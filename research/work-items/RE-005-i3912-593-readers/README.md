# RE-005 #3912 · Which checks consume the sub-builder list?

Exchange component. Static Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3ec973d625a1aced38545d4d46000651ed099323`. All addresses are
ELF virtual addresses and ends are exclusive. No gate change.

The [action-wire mapped inventory](../RE-010-node115-action-wire-mapped-inventory/inventory.tsv)
flagged these six functions by proximity. The callers, exchange state offsets
and exact validator rebuilds support exchange ownership. The four preparation
functions have separate spot and perpetual paths. Each pair calls its own
copy of the same share check. The measured result here covers the two
share checks only, with zero bytes proposed for action-wire.

## Observed paths

| Consumer | Preparation FDE | Market | Fee cap | Share call | Validator FDE | User lookup |
| --- | --- | --- | ---: | --- | --- | --- |
| 0x5561980 | 0x592fd30..0x59308a7 | spot | 1,000 | 0x59305ec | 0x5935530..0x59357b5 | 0x55ff7c0 |
| 0x5561980 | 0x59308b0..0x5931695 | perpetual | 100 | 0x5931052 | 0x5935530..0x59357b5 | 0x55ff7c0 |
| 0x55650b0 | 0x5932490..0x5933007 | spot | 1,000 | 0x5932d4c | 0x59352a0..0x5935525 | 0x55ff610 |
| 0x55650b0 | 0x59316a0..0x5932485 | perpetual | 100 | 0x5931e42 | 0x59352a0..0x5935525 | 0x55ff610 |

The consumers partition by the first row's asset at +0x20. See the
[admission](../RE-010-node115-order-batch-handler/),
[spot](../RE-010-node115-exchange-spot-orders/) and
[perpetual](../RE-010-node115-exchange-perp-orders/) probes.
The two spot callers compare r14 against 0x3e8. The two perpetual callers
compare it against 0x64. Above the cap they select error 0x13a. At the
share calls, rdi points to the result slot, rsi to the primary 20-byte
address, rdx and rcx pass the slice, and r8 points to the exchange.
All four compare the returned u16 with 0x1a2, then consult the approval
helpers 0x4ef43a0 and 0x4dc0460 on the success path.

For consumer 0x5561980 the configuration and approval offsets are +0x3858
and +0x888. Both increase by 0xb70 under 0x55650b0. The same delta appears
in the two [user lookups](../RE-008-i3928-exchange-user-known-115/),
which read clearinghouse vectors at +0x7c0 and +0x1330, stride 0x510.
Both probes read the common spot user index at +0x3f0. The verifier
checks the offsets in the actual lookup reached from each compiled
validator and the pointer, length and stride in the corresponding node
callee. The four target lookup calls select the key hash twice and the
two index searches. The outer names and types are inferences.

## Validator reconstruction

[shares.rs](shares.rs) models the [existing builder rules](../RE-010-node115-exchange-builder-fees/)
using the exchange state projections from the user lookup packet and the
[shared error envelope](../RE-009-abci-check-drop/). The synthetic Rust
tests use only local maps and address literals. A nonempty slice inserts
the primary in an initially empty set. Each 32-byte row contributes an
unsigned amount at +0 and an address at +8. In order, the checks are

- Empty passes. More than five rows gives 0x13d.
- Zero amount, u64 checked addition overflow or total above 100,000 gives
  0x13e. A lower positive total can pass. Eager `ok_or` explains the call
  at +149 that drops the unused error even after successful addition.
- Repetition of the primary or any earlier recipient gives 0x13f.
- An unknown new recipient gives 0x140. The primary is exempt.

In each node copy, offsets +88 and +192 call the insertion at 0x51d3200.
Offset +149 calls 0x5951270, +211 calls the layout-specific lookup, and
+486 and +582 call 0x51dc470 for the iterator cleanup. The exceptional
path calls 0x5242510 at +626, the PLT at 0x63f0a50 at +634 and through
the GOT at 0x64df4c0 at +639. The verifier resolves the PLT to the
`_Unwind_Resume` JUMP_SLOT at 0x64ee178 and the GOT to the panic helper
0x1680cab. No vtable or literal operands occur in either validator.

## Measurement

Rust 1.95.0, LLVM 22.1.2, Linux x86-64, release optimization, checked
overflow, three CGUs, LTO off, argument promotion and
`rotation-max-header-size=0`. [build.sh](build.sh) uses the two existing
locked dependency graphs and a temporary copy of the error model.
`first_key` retains a separate consuming iterator call, keeping the
tree traversal out of line. With a single use LLVM inlined that traversal
into a separate destructor. Allowing a loop header size of six instead
produces 690-byte bodies with four tree-walk calls and different LSDA
sites. This failed control is retained in [records.json](records.json).
These are experimental compiler settings.

[Two clean builds](offline.log) agree on both complete STT_FUNCs,
symbols, ELF RELAs, unwind records and controls. [bodies.bin](bodies.bin)
contains the two unlinked 645-byte symbols. They have the same code and
different lookup relocations. The two symbol roots, two source offsets
and outgoing lookup bindings are checked independently. Across both
functions 1,224/1,290 bytes agree raw and 1,218/1,218 outside RELA
operands. Each object has eight R_X86_64_PLT32 and one R_X86_64_GOTPCREL
fields, four bytes each with addend −4. No operand was placed. Negative
tests flip one bit in each of all 1,290 bytes, redirect the lookup to the
other layout, swap source lookup symbols, truncate the body, and corrupt
caller, relocation, CFI, personality and LSDA records. The redirected
operand still passes byte masking and fails the separate binding check.

The FDE ranges, CFA instructions including padding, CIE, Rust personality
and all five exception sites agree in both copies. Link-time pointers are
resolved through [unwind_compare_115.py](../../../tools/unwind_compare_115.py).
The cleanup landing pads at +616 and +618 converge. The cleanup call's
action filter −1 leads to +639. The 139-byte set destructor agrees outside
one relocation and reaches the same tree walk. No helper is claimed.
The compiled insert, shared-error drop, user lookup and tree walk have
389, 808, 123 and 354 bytes against 547, 815, 423 and 938 respectively.
Their complete bodies remain open in this build. The four parent FDEs
retain static call, extent, hash, state and unwind evidence. No comparison
credit for those parents, final linkage, external resolution or whole ELF.

## Direct preparation builds

[prepare.rs](prepare.rs) independently reconstructs the orchestration of
the four caller FDEs. [prepare.sh](prepare.sh) first rebuilds the two
validators as above. The second harness uses Rust 2024, the same locked
dependencies, the project [hybrid map](../../../src/node115-base/src/l1_map.rs)
and [allocator shim](../RE-010-i3919-exchange-l1map-try-collect/probe/base/src/lib.rs).
It gives error 0x104 its borrowed message and makes the same validator
visible inside the projection. External declarations represent the delay
check, conversion, alias search, notional, stake and account helpers.
Only synthetic test callbacks supply their values. The build does not
link or run the release objects. [prep_cases.rs](prep_cases.rs) checks
branch precedence, both layouts, alias reuse, fee and bid boundaries,
and grouping with five synthetic tests.

[preparation.py](preparation.py) compares all four complete STT_FUNCs from
two clean builds. [prep.bin](prep.bin) retains original unplaced bytes.
[preparation.json](preparation.json) includes all 142 compiler RELAs,
source and target unwind records, raw overlap measurements, helper
edges and all 138 target call and data references. No operation places
a displacement or applies a relocation mask to unequal extents.

| Preparation | Rust bytes | Node bytes | Raw equal at same offset | Source RELAs | Source / node LSDA sites |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x592fd30 | 2,963 | 2,935 | 273 | 34 | 6 / 6 |
| 0x59308b0 | 3,516 | 3,557 | 242 | 37 | 8 / 8 |
| 0x59316a0 | 3,516 | 3,557 | 242 | 37 | 8 / 8 |
| 0x5932490 | 2,963 | 2,935 | 272 | 34 | 6 / 6 |

**All four extents differ. Zero preparation bytes are claimed.** The
spot pair first differs at +21, the perpetual pair at +13. The observed
offsets of the state fields agree. Register use, block placement,
exception ranges and call operands differ. Rust emits a direct grow
call while the node goes through 0x64e8130. In this second build the
embedded validators are 703 bytes each, with 163-byte lookups. The
lookup fields identify the same two account layouts as in the separate
successful builds. Only the two original 645-byte validators enter the
candidate. The compiler configurations remain separate.

### Control flow and data

- The delay check sees the original input iterator. The consuming
  iterator tests the last Boolean at +54 against the end niche 2.
  The synthetic Rust tests construct only valid Booleans. A row error
  precedes the 100,000,000 priority maximum and the 0x6e empty result.
- In spot orders a nonempty trigger at prepared offset +25 gives 0x104
  with the 22 bytes at 0x938214. Grouping modes 1 and 2 give 0x104 with
  the five bytes at 0x93822a. Both precede the builder check.
- The narrower spot caller passes the alias container at +0x3c58 to
  0x366af60 via GOT 0x64e8118. The helper reads the indexed rows at
  container +0x48. The perpetual caller reads the same map at +0x3ca0
  inline. Its multi-entry path uses 0x4717440 then 0x3ed25b0. A
  48-byte entry stores its key at +8 and value at +28. The per-user
  approval lookup accesses an account at stride 0x100, with the
  hybrid approval map at +0x80. The stake comparison reads +0xd88.
  Wide state adds 0xb70 to the exchange offsets.
- Perpetual tables 0x936ffc and 0x93700c dispatch groups 0 through 3 to
  relative offsets +1069, +2700, +2727 and +1069. Modes 1 and 2 check
  rows before child count. The raw Rust table destinations differ and
  have the same mode partition. The target bounds panic points through
  0x6493b30 to the vendor indexmap source at line 762, column 26. The
  probe's own location differs and is recorded separately.

### Callee checks only

| Callee | CGUs | Raw | Outside ELF fields | CFI |
| --- | ---: | ---: | ---: | --- |
| 0x5962af0 prepared-vector growth | 16 | 95/100 | 92/92 | exact |
| 0x4dc0460 hybrid approval lookup | 16 | 285/292 | 284/284 | 4 padding bytes differ |
| 0x57f54e0 compact deque search | 16 | 444/459 | 439/439 | 4 padding bytes differ |
| 0x5946910 prepared-batch destruction | 1 | 54/60 | 52/52 | exact |

The two map CFAs differ only by four trailing DW_CFA_nop bytes per
function. The compact search and tree comparison share the memcmp
GLOB_DAT at 0x64dfb50, including calls through saved registers. The
growth path reaches 0x5963650 and 0x141e264 through its call and error
slot. Its finish-grow helper remains different, 349 versus 233 bytes.
The destructor uses GOT 0x64df4a0 twice for 0x635de30. It is 65 bytes
under 16 CGUs. The separate one-CGU build reproduces its 60 bytes
outside two ELF fields and records all caller edges to that symbol.
None of these four auxiliary windows is proposed for registration.
The tests flip each of their 911 target bytes individually, redirect
each of the 138 preparation references and corrupt source, table,
ownership, unwind and comparison metadata.

## Replay

Run these from the repository root with the pinned toolchain, cached
crates and node artifact, using two absent directories under work/.
The captured artifacts are read statically. The compiled test binaries
use synthetic values only. [offline.log](offline.log) records both runs.

```sh
p=research/work-items/RE-005-i3912-593-readers
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/prepare.sh" work/sub-build-a
bash "$p/prepare.sh" work/sub-build-b
python3 "$p/verify.py" --builds work/sub-build-a work/sub-build-b
python3 "$p/preparation.py" --builds work/sub-build-a work/sub-build-b
python3 tools/run_tests.py --only tests/test_action_wire_593_readers_115.py
```

Full reproduction of the four preparation functions, their other
callees and the linked node remains open.

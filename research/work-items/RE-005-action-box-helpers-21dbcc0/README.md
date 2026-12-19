# RE-005 #3912 · Boxed Action cleanup for tags 24, 36, 69, 75 and 81

Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component action-wire. Base 8601f56194. Which payloads account for the
untyped cleanup at 0x21dbcc0 and the two identical six-string drops?

## Evidence

The [earlier dispatch study](../RE-005-action-hip3-drop-21d9490/) checks
the 90 signed table entries at 0x5e4dfc in the 1582-byte FDE at
0x21dae40. The [object replay](check.py) follows each selected entry
in the compiled Box<Action> table to its PLT32 symbol and the corresponding
node entry to its direct destination. Each call passes payload offset 8.

| Tag | Node call | Full FDE start | Rust drop type inferred from the edges | Raw / length | RELA |
|---:|---|---|---|---:|---:|
| 24 | 0x21db032 | 0x21d60e0 | ValidatorL1UpdateReferenceOracleAction | 245 / 293 | 14 |
| 36 | 0x21db24e | 0x21d8a50 | TwapDetailsWire | 81 / 89 | 2 |
| 69 | 0x21daf2f | 0x21d91f0 | SendAssetAction | 111 / 135 | 6 |
| 75 | 0x21db040 | 0x21dbcc0 | SendToEvmWithDataAction | 97 / 113 | 4 |
| 81 | 0x21daef6 | 0x21daa90 | AgentSendAssetAction | 111 / 135 | 6 |

For tag 24, both 0x202abc0 and 0x206b4b0 load oraclePxs,
externalPerpPxs and scalarUpdates. Each has four calls to 0x21d60e0.
As in [SetGlobal](../RE-005-action-setglobal-drop-21d9280/), the map
drops call 0x2471fd0 and 0x24fa670. The unwind path also references
the wrapped map at 0x21d8370 and ScalarUpdates at 0x21d6d70. All
four helpers match outside relocations (674/674 fixed bytes).
The B-tree reaches dying_next at 0x2440700. Its local code generation
remains unresolved. ScalarUpdates and TwapDetailsWire both compile to
89 bytes. Their second capacity and pointer loads use +24/+32
and +32/+40 respectively. Swapping them fails at fixed offsets
51 and 65, even with both allocator fields masked.

Tag 36 checks the outer option before the call. The absent path
branches to the same block as tag 5, using a short branch in the
probe and a near branch in the node. For the two sends, only call
targets distinguish the placements. [RE-010 decoder objects](../RE-010-alt-action-deserializers/)
give three SendAsset edges from 0x20e0200, four AgentSendAsset edges
from 0x20d9cc0 and six TwapDetails edges from 0x2086b10 and 0x20f62e0.
The replay checks each complete source and node reader outside its
relocations, the symbol and the actual call displacement.

No such RE-010 edge was found for tag 75 in the lane. Instead, both
0x201e360 and 0x20a9130 load destinationRecipient, addressEncoding,
destinationChainId, gasLimit and data and each calls 0x21dbcc0 four
times. [The log](offline.log) gives all sites. Its four 24-byte string
fields precede the Bytes drop. The table pointer is at +96, the
function pointer at table +32, and the tail jump passes +120 by
address with the words at +104 and +112. The compiled bytes::Bytes
drop has that sequence. The parent also has the same 19 bytes before
the tag 8 EvmRawTx branch, including the indirect call at table +32.
These are layout observations. Runtime table instances remain open.

## Implementation and comparison

[Probe](probe.rs) instantiates the unchanged
[decoder crate](../../../src/node115-alt-trading-action-deserialize/)
and its existing locked dependencies, including bytes 1.11.1.
Two separate rustc 1.95.0 builds reproduce the [records](records.json).
Five full FDEs, four distinct unlinked text bodies, 645/765 bytes
equal raw, 637/637 outside 25 GOTPCREL and seven PLT32 fields of
width 4 and addend −4. CIE and CFI match. Only tag 24 has an LSDA
(44 bytes, equal). Reapplying the recorded bindings reproduces the
node bytes. These include allocator slot 0x64df4a0 (pointer
0x635de30), panic-in-cleanup slot 0x64df4c0 (pointer 0x1680cab),
unwind resume at 0x63f0a50 and the four oracle helper addresses.
These are checked bindings, conditional on the chosen target locations. Each function rejects truncation and a fixed
byte flip. The initial last-byte control landed inside tag 24’s final relocation, so the fixed-byte control now uses the first opcode. Changing the first displacement passes masking and fails
placement. Swapping the two send destinations fails the tag binding.

The [copy](../RE-001-node115-exact-copy-registration/),
[sysroot](../RE-002-node115-sysroot-peer-relocations/),
[foundation twin](../RE-001-node115-foundation-fde-twins/) and
[rematch](../RE-002-node115-harness-rematch-01/) records already count
these extents. No windows added or moved. The parent itself is 1237
versus 1582 bytes. Its dispatch prefix and selected arms support the
mapping, with no parent match claimed. Exact source definitions,
allocator internals and whole-node identity remain unresolved.
The probe calls two map destructors for tag 13. The node instead
constructs iterators inline at 0x21dafce. No gate change.

## SetGlobalAction control at tag 25

The earlier [capacity probe](../RE-005-action-setglobal-drop-21d9280/)
used explicit cleanup for two optional prices. Its ordinary 399-byte
control is sensitive to code generation. The [standalone probe](ordinary.rs)
keeps only the existing serialization crate’s SetGlobalAction drop.
There is no custom drop implementation in this driver. The same
locked dependencies at seven driver codegen units reproduce the prior
381-byte unlinked body, all twelve relocation fields and the unwind
data. Both map destructors also agree. At 16 units the original
399-byte miss returns. Two fresh builds at both settings agree in the
[log](ordinary.log). This shows the ordinary type suffices for
0x21d9280. The original compilation settings are unknown.

[Replay](ordinary.py) follows the object symbols and compares every
body with the first packet. The seven-unit dying_next still differs at
770 fixed positions and in CFI. Exploratory builds retaining both
probes with four units matched dying_next but changed VecDeque at
fixed offsets 87 and 90. They do not establish a single matching
build of the whole chain. No extra credit for tag 25.

## Tag 13 and the two set iterators

The [isolated Rust probe](sets.rs) retains the existing
NetChildVaultPositionsAction drop and both BTreeSet iterators and
their next methods. With two codegen units the standalone destructor
has 282 bytes. It calls dying_next twice, in the order of the Address
and Asset fields. [The replay](sets.py) takes the two symbols from
the destructor relocations at +119 and +231. With neither iterator
retained separately the standalone probe produced a 60-byte drop at
two units and called map destructors. With the iterators and a single
unit, the first step is 922 bytes and the second agrees at only 673
of 802 fixed positions. The [log](sets.log) includes the controls.

The node arm begins at 0x21dafce. Its null branch goes to 0x21db30a
and the nonempty path rejoins at 0x21db30e. Each loop reads three
words from the payload at +0 or +24, shifted by 8 in the box. Both
construct iterator state at rsp and test the result at rsp+72.
The replay checks both null paths, the branch destinations, the stack
stores, call arguments and back edges against the isolated drop.
It permits different register pairs for the second loop, skips nops
and compares the two loops in control-flow order. These observations
support the mapping. No parent bytes are counted or normalized.

| Call in box | Complete iterator FDE | Raw equal | Fixed equal |
|---|---|---:|---:|
| 0x21db336 | 0x2447f90..0x244833a | 906/938 | 906/906 |
| 0x21db3a6 | 0x24415c0..0x2441902 | 802/834 | 802/802 |

Each iterator has four allocator calls via 0x64df4a0, two calls to
unwrap_failed via 0x64df830 and two PC32 references to panic locations.
The compiler and node agree on the full path ending in btree/navigate.rs,
line 600 column 48 and line 198 column 39, at 0x642fba8 and 0x642fc20.
GOTPCREL and PC32 fields each use four bytes with addend −4.
CIE, CFI and the 20-byte LSDAs agree except for four trailing
DW_CFA_nop bytes in the second object’s CFI. Both reject truncation
and a first-byte mutation. These two rust-alloc functions are
already registered. The box unwind edges and the helper implementations
behind the GOT remain open. Next reproduce the inline loops inside the
full recursive drop in the same build as the five typed calls.

## Reproduce

From repository root on Linux x86-64, Python 3, Capstone 5.0.7,
pyelftools 0.33 and the pinned Rust toolchain. The script compiles
with ThinLTO, 16 codegen units, optimization 3 and overflow checks.
Static only. Use fresh output directories.

```sh
p=research/work-items/RE-005-action-box-helpers-21dbcc0
for x in a b; do bash "$p/build.sh" work/typed83$x; done
python3 -B "$p/check.py" --builds work/typed83a work/typed83b
for x in a b; do bash "$p/sets.sh" work/typed83$x work/sets84$x; done
python3 -B "$p/sets.py" work/sets84a work/sets84b | diff -u "$p/sets.log" -
for x in a b; do bash "$p/ordinary.sh" work/pure83$x; done
python3 -B "$p/ordinary.py" work/pure83a work/pure83b | diff -u "$p/ordinary.log" -
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

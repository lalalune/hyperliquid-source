# RE-010 · SendMultiSig structure hash, field encoder and token cleanup

This follows the [signer entries](../RE-010-node115-action-signer-entry/README.md)
at `b56b3739f20687772415147121c61c6bdc816223`. The input is Linux x86-64
node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is which of the previously unequal structure hash and field
encoder bodies can be explained by the chain formatter and code generation.
All addresses below are ELF virtual addresses.

## Chain formatting

The SendMultiSig hash at 0x3bc9b20..0x3bca04e sets up a String writer
before reading the selector at +72. It loads a pointer from 0x6479890 and
a length from 0x458700 using the same index times eight. It calls the
formatter at 0x167fa70, then feeds the string, hash and nonce through
the same field encoder. The four values are Local, Sandbox, Testnet and
Mainnet. [compare_hashes.py](compare_hashes.py) verifies the actual
relocated pointers, bytes and lengths against the separate Rust definitions.

The [earlier adapter](../RE-010-node115-action-signer-entry/unmatched.json)
produced a relative offset table and 83 differing bytes outside relocations.
Compiling the Display implementation separately brought this to two
differences at offsets 319 and 330, with the pointer and length loads
reversed. Calling `Formatter::pad` within each match arm in
[chain.rs](chain.rs) gave the observed load order. The separate rlib
tests a code generation hypothesis. Its name and placement do not identify
an original crate boundary.

## Field encoding and cleanup

The call sites at 0x3bc9cb1, 0x3bc9d11 and 0x3bc9d52 use 0x64e0138,
which resolves to 0x169f9c0..0x16a0363. The standard link generates 2,505
bytes for that field encoder. A second experiment sets the LLVM aggressive
tail duplication placement threshold to one. Its 2,467-byte encoder and
184-byte exception table match. This experiment also reproduces the
in-place collection at 0x16a2020 and its call back into the encoder. The
same setting changes the inner signer to 1,288 bytes versus 1,300.
[negative.json](negative.json) preserves both unequal bodies, the original
target bytes and relocations. The registry replaces the unequal field
encoder row with the verified comparison. Its original record remains
in the [signer packet](../RE-010-node115-action-signer-entry/unmatched.json).

The Agent hash at 0x14ceb60..0x14cef8c still differs at 53 positions
outside relocation fields. The first difference at +934 is a branch to
a later cleanup block. In the target, the vector drop at +0x3c4 leads to
a resume call at +0x3cc. Another resume call follows the deallocation at
+0x400. Both resolve to the same PLT entry at 0x63f0a50. In the rebuild
a short jump at +0x3c9 shares the +0x3fa resume call. The exception tables
have 17 target call-site ranges and 15 rebuilt ranges. The two complete
bodies, both tables and five checked destructor call sites are in
[negative.json](negative.json). No Agent hash bytes receive credit.
Its separately checked temporary and recursive token destructors are
0x14c5020 and 0x1538a50. The corresponding SendMultiSig pair is
0x3d0c170 and 0x3d8fae0. Their dispatch tables and recursive destinations
distinguish the copies.

## Evidence

Change types: non-ui

Test results: Two links per configuration agreed on the extracted records,
including the negative comparisons. [replay.py](replay.py) repeated the
static signer probes and checked all four harnesses against the same
[98 triples](../RE-010-node115-action-signer-entry/entries.tsv). Each
verified 294 digests and recovery results and 100 field-name strings and
capacities. Only independently compiled Rust ran. The captured ELF served
as data for static analysis. No private keys or external services were used.

Proof of change: [records.json](records.json) binds the complete ELF FDEs
to STT_FUNC sections, LSDA bytes, direct calls, indirect slots, relevant
vtable entries and data. [rebuilt.hex](rebuilt.hex) contains the raw
object bodies. Every code relocation is a four-byte PC32, PLT32 or GOTPCREL
field with addend −4. Rebinding must recover the full target bytes. Each
comparison rejects a changed opcode, each field rejects a one-byte binding
shift and all 54 jump table entries reject a one-bit change. The two links
use the same generated source path to avoid compiler-generated symbol
differences. Across checkouts reproduction allows changes to anonymous
symbol hashes and promotion numbers in textual references.

| Configuration and ownership | FDEs | Raw equal bytes | Equal outside relocations | Fields | Equal LSDA bytes |
|---|---:|---:|---:|---:|---:|
| Standard, first-party SendMultiSig | 1 | 1,196/1,326 | 1,190/1,190 | 34 | 112/112 |
| Standard, dependencies | 8 | 1,883/2,112 | 1,868/1,868 | 61 | 236/236 |
| Alternate, dependencies | 5 | 3,373/3,677 | 3,337/3,337 | 85 | 344/344 |

Runtime logs: [Offline results](validation.txt) include input hashes,
tool versions, commands and both comparison and replay output. Run from
the repository root with the offline Cargo inputs described in the
[signer packet](../RE-010-node115-action-signer-entry/README.md).
[build.sh](build.sh) reuses its public recovery rlibs and driver, moving
only the chain definition out of the typed adapter. Both configurations
use rustc 1.95.0, edition 2021, optimization level 3, overflow checks and
ThinLTO. The alternate adds
`-Cllvm-args=--tail-dup-placement-aggressive-threshold=1` on the final link.

```sh
p=research/work-items/RE-010-node115-action-signer-entry
d=research/work-items/RE-010-node115-action-struct-hash
bash "$p/build.sh"
bash "$d/build.sh"
python3 -B "$d/compare_hashes.py"
python3 -B "$d/replay.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

These are separate per-function comparisons. No single tested configuration
reproduces all of the signer and encoder bodies. The primitive-types source
path at 0x64bd670 differs even though line 38 column 1 agrees. Other
uncompared callees and data, the Agent unwind layout, the inner serializer,
the batch collector and complete linked identity remain open. No gate is
requested. Can the inner serializer's 702-byte target be explained by the
boundary between tuple serialization and the nested action writer?

## Restore the unlinked SendMultiSig hash after the Wave 1 withdrawal

RE-005 and RE-010 #3912 on `01ed5da7e4110d9f4eb5c7e2345b5bf3909acde6`.
The [signer tests](../../../tests/test_action_wire_signer_entries_115.py)
now follow the chain below in Linux x86-64 #115. Offsets locate signed
four-byte operands within their calling functions. Each indirect call uses
the slot resolved from the instruction and the ELF relative relocation.

| Caller | Offset (decimal) | Slot | Destination |
|---|---:|---|---|
| Outer signer 0x3d38530 | 91 | direct | 0x46e2460 |
| Typed digest 0x46e2460 | 23 | direct | 0x3bcae80 |
| EIP-712 adapter 0x3bcae80 | 315 | 0x64e95b0 | 0x3bc9b20 |
| Structure hash 0x3bc9b20 | 55 | 0x64e95b8 | 0x3bca050 |
| Structure hash 0x3bc9b20 | 403, 499, 564 | 0x64e0138 | 0x169f9c0 |

This distinguishes adjacent slots for the structure hash and type hash.
The test follows the two table references at +313 and +324 independently,
resolves all four string addresses, reads each length and checks the bytes.

The [registry](../../byte-windows/fp-action-wire.json) uses the complete
unlinked 1,326-byte standard-profile STT_FUNC at offset zero of
[rebuilt.hex](rebuilt.hex). Two links agree on all 1,190 fixed bytes and
112 exception-table bytes. All 34 RELA fields are zero. The raw agreement
is 1,196 bytes. The [earlier experiment](../RE-010-i3912-action-wire-remaining-relocations/comparison.json)
filled 14 fields and obtained 1,252. [Wave 1](../RE-005-node115-wire-low-wave1-withdrawal/README.md)
filled ten more and obtained 1,290. Two high bytes at decimal offsets
1,061 and 1,248 were already zero. The test accounts for every changed
position. Both placement results remain diagnostic.

The [offline log](registry-check.log) includes four new links, 98 public
fixture triples per link, all four chain selectors, the unequal extents
and the 53 unresolved Agent differences. The negative results above are
unchanged. This restores one comparison and changes no gate. Run the
commands above and the two unittest modules named in the log.

### Integration on b4bf70bf4e53c22a53ee33a913fbf645fca795d9

The earlier 1,096 overlap reports were gone on this revision. With the
SendMultiSig row restored, the overlap scan was empty and `make catalogue`
succeeded. The [log](registry-check.log) also records the independent
packet check failure and three regression failures before their reruns.

* The [remaining relocations test](../../../tests/test_action_wire_i3912_remaining_relocations_115.py)
  checks each proposed body. The separate raw-only trailingStop comparison
  at 0x46d4190 retains all 1,133 differences. The test requires its original
  extent, source, target digest and exact positions if it is unqualified.
* The [ownership test](../../../tests/test_action_wire_owned_inventory_115.py)
  sums the A, B, C and M rows of the later [function inventory](../RE-010-node115-action-wire-function-inventory/README.md)
  independently. Its 4,471 functions already include 0x41c5490 in C through
  0x3bca050. The older caller-only list cannot establish a function count.
  Restoring a comparison adds no function to that inventory.
* The [first-party census](../../../tests/test_first_party_byte_census_115.py)
  checks the signer collector alongside every first-party comparison. Six
  previously unlisted partials had caused the combined check to fail.
  The test now pins the residual positions of the four orderbook sweeps
  (51 each), 0x5aed4a0 (two) and 0x4487fa0 (seven). It still rejects any
  unlisted failure. All six remain unqualified.

### Which first-party bodies coexist in one link?

RE-010 #3912, Linux x86-64 node #115, base
`c5bc43f2b609d47851be37a82bf578df5a773cb6`. The
[joint comparison](compare_signers.py) selects whole STT_FUNC sections from
one standard ThinLTO build at a time. Each of two builds reproduced all
eight [entry functions](../RE-010-node115-action-signer-entry/README.md),
the SendMultiSig structure hash and the
[shared recovery wrapper](../RE-010-node115-action-public-recovery/README.md).
These results are for the input objects retained by the linker. They do
not establish the final linked addresses or cover all callees.

| Bodies per link | Raw bytes equal | Equal outside RELA | PC32 | PLT32 | GOTPCREL | LSDA bytes equal |
|---:|---:|---:|---:|---:|---:|---:|
| 10 | 7,744/8,477 | 7,709/7,709 | 47 | 54 | 91 | 492/492 |

The comparison selects by crate, implementation, function and exact extent.
The two Typed instances have different extents. Across layouts, the name
check omits Rust hash suffixes, LLVM promotion numbers and anonymous
symbol identifiers. The comparison between the two new builds checks
the complete relocation records. The code mask covers only their 192
four-byte operands. Binding to the previously observed destinations
reproduces each target body. Shifting any one destination by one byte
fails. No function is raw equal. The alternate field-encoder profile
produces five unequal first-party extents, recorded in the
[offline output](joint-check.log).

Changing the Chain definition moved the 15-byte formatted name fragment
from offset 220 to 199 in the object's string pool. The five references
from 0x3bca050 are checked by following the actual object fields, including
the prefix pointer and length. The earlier 53 fixed-byte differences
in the Agent structure hash at 0x14ceb60 remain outside the ten bodies.
This result leaves the identity gate open.

#### Recovery edges and negative control

The direct, inner and outer signer operands at +139, +865 and +141
all select 0x64e0ad8, which points to 0x1536a90. The
[regression tests](../../../tests/test_action_wire_signer_entries_115.py)
verify the 29 relative jumps at 0x466818 and the seven callee FDEs
of the recovery wrapper. Across the ten functions there are 48 distinct
local callee addresses. The initial test assumed that every addend was
−4. The two exceptions below distinguish the Once state from its
initializer. Offsets are decimal and relative to 0x1536a90.

| Operand | Addend | Effective address | Use |
|---:|---:|---|---|
| 476 | +4 | 0x64f00a8 | Read the state word, initially 3 |
| 526 | −4 | 0x64f00a0 | Load the pointer |
| 1180 | −4 | 0x64f00a0 | Take the address of the cell |
| 1205 | +4 | 0x64f00a8 | Take the address of the state word |

The initializer at 0x5c4dfd0 is distinct from the static context reached
through 0x64df9d0 and 0x64ffaa0. The registered input now uses the
unchanged 1,247-byte compiler output, with 1,183 raw matches and all
16 operands zero. The historical placement at +1061 and +1238 gave
1,191 raw matches. It remains a separate diagnostic. The original
records and both byte archives are unchanged.

To reproduce, use the builds above and run from the repository root.

```sh
d=research/work-items/RE-010-node115-action-struct-hash
python3 -B "$d/compare_signers.py"
python3 -B -m unittest -v tests/test_action_wire_signer_entries_115.py
```

#### Registry prerequisites

On this base `make catalogue` could not load the signer records because
the two [runtime rows](../RE-012-node115-small-bodies-03/README.md) from
`bdd09ce13ea` referenced unpinned files. The
[packet manifest](../RE-012-node115-small-bodies-03/MANIFEST.sha256)
and offline verifier established the hashes of `records.json` and
`bodies.bin`. All 11 controls were rejected. Using those hashes in
the registry allowed catalogue generation to complete. No runtime
code or comparison was changed.

The first-party census had six additional unqualified rows on this base.
The test checks their exact difference positions, sizes and raw counts.
The three asset links, two exchange snapshots and DEX book constructor
retain their respective five, eleven and 29 fixed-byte differences.
Unlisted failures still fail the check. See [joint-check.log](joint-check.log)
for the failed controls and the subsequent runs.

### Agent cleanup paths at 0x14ceb60

RE-010 #3912. [agent_cleanup.py](agent_cleanup.py) checks whether the
different layouts change the handlers reached at calls. The
[offline replay](agent-cleanup.log) uses both standard ThinLTO objects,
the unchanged [negative comparison](negative.json) and the #115 ELF.
Each object reproduces the 1,068 bytes, 26 RELA entries and 96-byte
exception table. The target FDE owns the 104-byte table at 0x1732d8.

The rebuilt function decodes to 223 instructions and the target to 224.
At +0x3c9 the rebuild jumps to +0x3f7 to put the exception pointer in
RDI and call the unwinder. In the target the same register move follows
the vector drop directly. The calls at +0x3cc and +0x400 both reach the
verified PLT entry for `_Unwind_Resume`. The next block starts six bytes
later in the target. A two-byte NOP at +0x40e takes the place of an
eight-byte NOP at +0x408, so the cleanup loop starts at +0x410 in both.
The branch displacements at +0x3a6 and +0x414 account for two of the
53 fixed differences. All other fixed differences lie from +0x3c9
through +0x40f.

The check pairs the remaining 16 branches by destination and checks
every call against a source relocation, including the second use of
the shared resume. The log records 13 local callee ranges and hashes.
The other two destinations are dynamic imports. For each call the
lookup uses the return address minus one and preserves the distinction
between no entry and an entry with no landing pad.

The single source range covering the vector drop and two temporary
drops splits around the extra resume. The three target calls at
+0x3c4, +0x3d9 and +0x3e3 all select +0x405 with action 1. The extra
resume selects a null landing pad with action 0. All 15 source and
17 target ranges contain checked calls. Changing each call operand,
landing pad or action independently failed the comparison, as did
four cleanup instruction changes. This establishes the static call
and handler mapping only. No panic was injected into the captured
node. The original 913/1,068 raw comparison stays unqualified.

Run after the builds above, or omit `--links` to use the saved object
records and the pinned ELF alone.

```sh
python3 -B research/work-items/RE-010-node115-action-struct-hash/agent_cleanup.py --links
python3 -B -m unittest -v tests/test_action_wire_signer_entries_115.py
```

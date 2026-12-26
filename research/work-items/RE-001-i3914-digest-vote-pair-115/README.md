# RE-001 · #3914 · Digest vote insertion on Linux node #115

Component l1-shared, also tracked as an open row in #3923.
Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`.

## Complete traversal comparison

The [open-vote counters](../RE-011-i3917-bridge-open-vote-counts/README.md)
suggest projecting the records before counting and combining the two
filter predicates. The revised build also uses the counter's overflowing
add with a saturating fallback. In the private add_one helper the
signer is followed by the height and then the digest. The generic
height bound is Clone instead of Copy. The digest retains Copy.
The concrete types and public call order are unchanged. These are
source hypotheses. The harness still uses stand-ins for external predicates.

[traversal.bin](traversal.bin) is the unlinked Rust section. Each copy
has 6,121 bytes, 1,276 instructions and 44 calls. The [comparison](traversal.json)
records all 48 compiler relocations (29 PLT32, 15 GOTPCREL, 4 PC32).
The verifier checks the operand boundaries and uses measured #115
destinations to fill only those fields in [linked.bin](linked.bin).
Both functions match byte for byte after target-assisted placement.
The compiler supplies 5,929 bytes per function. The remaining 192 bytes
come from the target. Independent destination recovery is still open.

The [digest-first control](digest-first.bin) puts the digest before the
height and relaxes the digest bound instead. Its relocation and unwind
records are identical. Only +0x238, +0x239 and +0x246 differ. This control
tests the low bit of dl and jumps on zero. Both #115 and the height-first
build compare dl to 1 and jump on inequality. The verifier rejects the
control as a candidate. No branch bytes are patched or masked.

The verifier compares range, CFA program, normalized CIE, personality,
LSDA, types and decoded call sites to both frame records. The history
collector call at +0x16cd has a distinct cleanup jump at +0x178a, separate
from the overflow path at +0x174e. No gate change is claimed.

## Earlier staging experiment

The [emulation packet](../RE-009-i3923-vote-insert-emulation-115/README.md)
left the 20 / 12 byte split of the signer unresolved in the Rust build.
The [sibling harness](../RE-001-i3914-hash-signature-add-537b870/README.md)
already instantiates the two-family tracker over a u64 height, 32-byte
digest and 72-byte value. The experiment reuses its chained iterator
and changes which calls are inlined. It reproduces the split in both
target copies. Signatures and digests are opaque data here.

| Complete function | Bytes | Instructions | Calls |
| --- | ---: | ---: | ---: |
| 0x28aeac0 to 0x28b02a9 | 6,121 | 1,276 | 44 |
| 0x28b2f10 to 0x28b46f9 | 6,121 | 1,276 | 44 |
| [Rust section](insert.bin) | 6,103 | 1,279 | 44 |
| Without iterator overrides | 8,747 | 1,846 | 49 |
| Array and flatten control | 6,005 | 1,254 | 44 |

The earlier 6,103-byte build is retained as a control. The name a537b870 identifies the sibling instantiation
retained in the Rust driver. It is not a proposed address for this
comparison. The l1-shared allocation follows its [inventory](../RE-001-node115-l1-shared-binary-inventory/inventory.tsv).

## Observed operands in the earlier staging experiment

The node bodies differ at 116 byte positions. All differing instructions
are direct calls or RIP-relative references. After accounting for their
different starts, 43 of these instructions have a common destination.
The five other calls form two entry / or_default pairs and a collection
boundary. [records.json](records.json) lists the destinations in address
order, compiler relocation fields, frame offsets and control hashes.
All offsets below are relative to the start of the respective function.

- The two presence bytes are at +0 and +33 of the pair passed in r8.
  The first payload uses two 16-byte loads from +1 and +17. The second
  uses 16 bytes and four bytes starting at +34.
- The branch at +0x174 enters the key arm at +0x4ac. This stages 16
  and four bytes, then reads eight and four more from key offset 20.
  The address arm stages only the first 20 bytes. There is no claim
  about the contents of the remaining 12 bytes for an address.
- The shared copy at +0x1c4 writes a tag followed by the payload at
  rsp+0x2f0 in the node and rsp+0x300 in Rust. The two insertion arms
  load 20 and 32 bytes respectively. The verifier checks these selected
  instructions and both map insert symbols. It does not prove a full
  register or stack trace between the regions.
- The comparison against 2,199 precedes the map updates. The later
  comparison against 2,201 and the ten-item bound are separate checks.
  Their meaning follows the earlier behavioral evidence.

Two node intervals, [0, 0x6fc) and [0x1030, 0x178a), each contain
361 instructions with the same mnemonics and widths as the compiler
intervals beginning at 0 and 0x1020. This does not compare all operands.
The middle traversal differs, including iterator placement and indirect
memcmp calls. The stack reservations are 0x398 and 0x3a8 respectively.
Predicate implementations, unwind identity, exact source and full
call closure remain open. This packet adds no execution claim.

## Search helpers in the same build

Both node functions call the same four VecDeque searches at seven
sites. The rebuild follows the corresponding seven E8 relocations in
the tracker to four distinct definitions. Two previously registered
rust-alloc windows retain five unplaced memcmp references each.

| Node start | Node call offsets | Compiler call offsets | Bytes | Registry change |
| --- | --- | --- | ---: | --- |
| 0x24c9200 | 0x458 | 0x458 | 311 | Already equal |
| 0x24c6b60 | 0x5d8, 0x114d | 0x5d8, 0x113d | 509 | 489 to 509 equal |
| 0x24c98a0 | 0xa7a, 0xe0a | 0xa5a, 0xdea | 509 | 489 to 509 equal |
| 0x24cbcb0 | 0xc36, 0xf96 | 0xc46, 0xf86 | 455 | Already placed |

For each helper [searches.json](searches.json) preserves the original
compiler section and actual relocation fields. The verifier derives
the unique memcmp GLOB_DAT slot from the ELF dynamic relocation and
symbol tables. It requires a zero displacement and GOTPCREL addend
-4 on every indirect call, then computes each displacement from the
slot and the end of the field. It compares the complete [result](placed.bin)
with the corresponding FDE only after placement. The two 509-byte
unlinked bodies have the same respective hashes as their earlier
registrations. Both previous rows remain under prior_candidate.

This adds 40 equal bytes in existing foundation dependencies. No search
is counted twice. The two tracker bodies still differ from the node.

## Clone calls

A newly selected result includes copies of both signer maps.
The same build contains two recursive tree clone functions and two
deque clone functions. Both node copies reach all four targets.

| Node VA | Role | Equal bytes before | Equal bytes after | Remaining fields |
| --- | --- | ---: | ---: | ---: |
| 0x245deb0 | Key tree | 1,259 | 1,267 | 8 |
| 0x2467470 | Address tree | 1,262 | 1,270 | 8 |
| 0x24ea0d0 | Key deque | 868 | 872 | 3 |

The verifier follows the tracker call relocations into the definitions
in [clones.json](clones.json). For each definition it checks all bytes
outside its own relocation fields against the prior compiler section.
It uses the prior placed bytes as input and only writes unresolved
zero fields. The two tree bodies each have two PLT32 references to
their own defining symbol. These bind to their own starts. For the
deque, both compiler bodies name the same reserve specialization.
The independently placed address deque at 0x24f49f0 calls it through
field +298. That field determines the destination for field +279 in
the key deque. No measured displacement is needed for these predictions.

[clones.bin](clones.bin) contains the three updated bodies. The 19
remaining fields still have their previous masks. In particular, several
candidate drop helpers and panic locations have duplicate matches.
The verifier checks all unmasked bytes after planning. These placements
add 20 raw-equal dependency bytes and no new complete function.
See the [prior tree](../RE-002-node115-thinlto-constant-references/README.md),
[deque](../RE-002-node115-sysroot-imports-link/README.md) and
[reserve peer](../RE-002-node115-sysroot-peer-relocations/README.md)
comparisons.

## History heights collector

Both trackers call a collector at +0x16cd. The [original Rust
probe](../RE-009-node115-abci-history-heights/README.md) supplies the
834-byte body and eight fields. For each signed PC-relative displacement
in the #115 witness at 0x2366e20, recover the destination by adding the
address after the field. Subtract the corresponding address at 0x2376960.
This assumes the two copies share destinations. It uses the first copy's
linked fields, so this is a replay of linked evidence.

Four fields reproduce [wave 3](../RE-009-i3923-abci-relocations-wave3/evidence.md)
exactly. Placing the other four at offsets 101, 304, 564 and 712 brings
0x2376960 from 820 to 834 matching bytes. Only after constructing the body
does the verifier compare it to the second copy. The registry preserves
both prior candidates. All 14 additional bytes belong to rust-alloc under
ABCI.

## Build and controls

[build.py](build.py) copies the existing offline harness to temporary
storage under work. It requests inlining of tally::count and sat_sum.
The first build supplies the two BTreeMap iterator symbols. Two further
clean builds use LLVM's noinline attribute on those symbols only. This
keeps one direct height-iterator call and four candidate-iterator calls.
These are deliberate experimental settings. No node build flags are
inferred from the result. The array control replaces the chain with an
array and flatten and must fail the selected staging check even though
it has the same total call count. Two more clean builds must agree on
the revised traversal bytes, fields and unwind record. A final build
reproduces the digest-first control.

From the checkout root with work/ present, Rust 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33 on Linux x86-64:

```sh
p=research/work-items/RE-001-i3914-digest-vote-pair-115
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B tools/run_tests.py tests --only tests/test_l1_shared_digest_vote_pair_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Only compiler outputs and target bytes are inspected. Neither the
compiler-produced program nor the captured node is run.

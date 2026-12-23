# RE-008 #3928 · When does staking restore initialize the argument cache?

Staking, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 435cc5d468. ELF VAs and exclusive ends. Static comparison only.
This follows the [signer projection](../RE-008-staking-profile-signers-3dc9ec0/)
through the second collector, conditional force and removal loop.

## Complete restore comparison at 0x3c374e0

Reference 176dfdc5d1 plus this lane's earlier set projection. The
following result supersedes the caller mismatch below. The earlier
comparison and its negative controls remain reproducible.

The unit-valued tree in [census.py](census.py) keeps the jailed header
at +0x180 and projects keys with `iter().map(|(key, _)| key).copied()`.
At +267 this emits `0f 95 c2` (setne dl). The null-root edge skips
the length load at +272 and rejoins at +279. Both paths store the
zero-extended presence flag twice in the iterator. Loop padding is
`66 90` at +446. Changing just the key projection to `keys().copied()`
returns to 722 bytes with the copy at +280. Both Rust representations
model an ordered set. Neither the exact original type nor the use of
an explicit length hint follows from the match.

[Raw comparison](census.json) and [offline replay](match.log) cover
the 706-byte FDE and Rust STT_FUNC. **648 bytes agree before placement,
706 after placement.** The section in [bodies.bin](bodies.bin) is
unplaced compiler output. Six PLT32, four GOTPCREL and five PC32
fields use S+A-P. At +404 and +582 the symbol is the cell base and
the addend is 20, giving the state at +24. All other addends are -4.
The registry masks those 60 field bytes. This replay additionally
checks every placed byte, all decoded destinations, the seven cleanup
rows and the full 52-byte LSDA. The CFI program agrees apart from
four trailing object NOPs. The verifier checks the CIE personality,
FDE links, code range and LSDA pointer separately.

| Rust 1.95.0 ThinLTO | Constructor | Collector | Removal | Set drop |
| --- | ---: | ---: | ---: | ---: |
| #115 | 425 | 882 | 377 | 845 |
| 16 units, import 50 | 425 | 676 | 377 | 695 |
| 5 units, import 85 | 415 | 1689 | 377 | 845 |

Both configurations reproduced the same unplaced caller twice. The
first also places the constructor, removal and both Once methods as
below. In the second, the direct calls at +518 and +687 reach the
same destructor symbol. Its 821 raw equal bytes become 845/845 after
placement at [0x392ea10,0x392ed5d), with matching CFI and LSDA.
Fields +51, +690, +781 and +824 select the deallocator slot, +831 the
Location at 0x646ebc0 (navigate.rs line 600 column 48), and +837 the
unwrap_failed slot. Only the first restore build is registered.
No additional credit for the alternate build or existing helpers.

Run from the repository root in the environment below.

```sh
p=research/work-items/RE-008-staking-restore-3c374e0
python3 -Bu "$p/census.py" >work/restore-match.log
cmp work/restore-match.log "$p/match.log"
```

The replay repeats the 120 projection cases and both initializer
outcomes with the unit-valued map. It rejects a shifted start, all 15
shifted addends, one bit flip at each target byte and 52 LSDA flips.
Use `--write` to regenerate census.json and bodies.bin. Registration
used `python3 -B "$p/register.py"` followed by `make catalogue`.
The initializer is still a stand-in. The combined build below adds
the separately matched 0x3d6eee0 collector to this caller. Integrated layout, transitive helpers
and identity remain open. No acceptance gate change.

## Restore and both collections in one build

The [combined replay](linked.py) resolves the caller's PLT32 fields at
+241, +384 and +473 to three actual functions emitted in one build.
It uses the [borrowed retirement tree and iterator wrapper](../RE-008-staking-restore-collect-3d6eee0/probe.rs)
with the unit-valued jailed map. The wrapper projects a key on each
step. There is no cast between Rust collections and the borrowed model.
With 16 units, import limit 150 and inline threshold 250, two independent
compilations gave the following [comparisons](linked.json).

| #115 VA | Role | Raw equal | Equal after placement |
| --- | --- | ---: | ---: |
| 0x3c374e0 | restore | 648 | 706/706 |
| 0x451d9a0 | active signer set | 389 | 425/425 |
| 0x3d6eee0 | stale key collector | 833 | 882/882 |
| 0x39038f0 | removal | 345 | 377/377 |
| 0x455a9e0 | retired ring search | 435 | 455/455 |
| 0x43bd910 | vector reserve | 130 | 142/142 |
| 0x1568980 and 0x155fd80 | Once methods | 66 each | 78/78 each |

The 0x3d6eee0 call at 0x3c3765f reaches one specialization with
13 relocation fields. Four iterator calls resolve to one symbol.
Shifting each destination separately breaks equality. The CFI and
LSDA checks use the same rules as the first replay. Some Location
pointers in this build address strings inside a merged section. For
example, the path for 0x63fe278 starts at .rodata.str1.1 +9. The
verifier checks the absolute relocation and reads from the symbol
value plus its addend before comparing the path bytes.

The destructor is still unmatched **in this build**. Both direct
references resolve to the same symbol. All six displacements place
as expected, but two pairs of moves appear in opposite order.
At +67 and +500 the target puts RBX in RDI before zeroing EAX with
a move. The compiler emits the zero first. Fourteen positions differ
after placement. No reordering or masking is applied. The iterator
step, first predicate and modeled tree search have respective lengths
5/534, 270/391 and 359/243. Next follow the five-byte jump to the
underlying iterator and compare its tree descent. No additional
registry or gate credit.

From the repository root, replay with the same compiler and tools.
[Offline output](linked.log) includes 44 restore passes over both
retired-key layouts, repeating each input after removal.

```sh
p=research/work-items/RE-008-staking-restore-3c374e0
python3 -Bu "$p/linked.py" >work/restore-linked.log
cmp "$p/linked.log" work/restore-linked.log
```

## Observations

At 0x3c1292b the loader calls through 0x64e4f08 into
[0x3c374e0,0x3c377a2), FDE 0x12440e4, CIE 0x103d604, LSDA 0x2f8314.
At +388 the return from 0x3d6eee0 leaves a vector at RSP+24.
R15 takes its length. Zero jumps at +396 to +541, bypassing the
read of 0x64f01d8 at +402 and the removal loop. Nonzero state at
+410 branches to +558. The cold path passes a nested pointer to
0x64f01c0, state address +24, ESI 1, table 0x63fe250 and Location
0x63fe278 (once.rs line 219 column 20) through 0x64df9f0 to 0x5c87d50.
Both normal paths reach +416 with the original length. The loop copies
a 20-byte key to RSP and calls 0x39038f0 with state+0x180 at +472.

The table contains size and alignment eight. Both relocated methods call
through the cell and copy 24 returned bytes. The cell's initializer points
to 0x1568de0, the same [argument cache](../RE-009-node115-maintenance-argument-cache/)
as checkpoint maintenance. That work identifies the dispatcher use of
table +32. Restore itself never reads the resulting string. The cold
call can unwind before any removal. The probe models a String with
an empty initializer. Its initializer bytes differ from the target.

### Cleanup

The seven LSDA rows in [comparison.json](comparison.json) include four
landing pads. Offsets here are relative to each function start.

| Call | Target range and pad | Probe range and pad | Resource state |
| --- | --- | --- | --- |
| second collector | [373,388) → 647 | [377,392) → 663 | active set only |
| removal | [466,477) → 652 | [482,493) → 668 | capacity and pointer in R12 and R14 |
| force | [579,614) → 619 | [595,630) → 635 | vector still on stack |
| drop while unwinding | [679,692) → 700 | [695,708) → 716 | panic in cleanup |

The force and removal paths free nonzero capacity times 20 through
0x64df4a0 and then drop the active set. The first two vector ownership
states use different storage. CFI differs in the advance after +17
(513 versus 529) and four trailing probe NOPs. Personality, CIE and
FDE links are checked separately.

## Earlier BTreeSet comparison

[restore.rs](restore.rs) uses the prior probe's State layout, allocator,
reserve users and bridge. The interpretation of 0x3d6eee0 as collecting
jailed keys missing from both signer sets follows its
[separate build](../RE-008-staking-restore-collect-3d6eee0/). The Rust
probe exposes the local vector's invariant length across the acquire.
The immutable vector never escapes. This compiler hint is an experiment,
and original source syntax is unknown.

**The BTreeSet variant remains unmatched.** The earlier probe emitted 726 bytes.
Moving iteration outside the force condition alone emits 742 and reloads
the length. The invariant build emits 722 against 706, with 276 raw
positions equal over the common prefix length. At +267 the target sets
DL directly. The probe sets DIL and moves DIL into DL at +280 on both
root paths. This adds four bytes. Loop alignment grows from two to
fourteen bytes. The loop begins at +464 instead of +448. The diagnostic
pairs all 168 target instructions with the 169 emitted instructions,
checking exact bytes outside that register change, the extra copy,
the alignment NOP, local jump encodings and 15 external fields. It checks
jump destinations by instruction and compares the relocation roles to
decoded target destinations. There is no normalization or credit for
this unequal extent.

| Same build, existing windows | Raw equal | Equal after placement | Fields |
| --- | ---: | ---: | ---: |
| active set 0x451d9a0 | 389 | 425 | 9 |
| removal 0x39038f0 | 345 | 377 | 8 |
| vtable +24 0x1568980 | 66 | 78 | 3 |
| vtable +32 0x155fd80 | 66 | 78 | 3 |

The verifier follows actual symbols and table relocations. It applies
S+A-P to PC32, PLT32 and GOTPCREL fields using the observed destination
or slot. No masks. The methods have the same unplaced text. Their
different displacements resolve to the same unwrap Location at 0x63fe330
(once.rs line 219 column 49) and two panic slots. The removal path
also checks both BTree Locations and the height assertion bytes.
Helper CFI and LSDA checks reuse the projection verifier. No new
registrations or gate change. This build still misses the second collector
(697/882) and set drop (695/845). Transitive callees, the original
initializer, integrated data layout and whole-component identity remain
open. Next isolate why the second tree's presence byte crosses the
root branch in a separate register.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools
0.33, rustc 1.95.0. Edition 2024, opt-level 3, overflow checks, PIC,
16 downstream units, ThinLTO, import limit 50, linker disabled for
object capture. Only authored system-allocator tests execute.

```sh
p=research/work-items/RE-008-staking-restore-3c374e0
python3 -Bu "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c374e0 --stop-address=0x3c377a2 artifacts/node/115/hl-node
```

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log) records duplicate builds, 120 projection cases and two fresh processes testing zero, all-retired and stale keys with successful and panicking initializers. The latter checks a second attempt observes poisoning and preserves keys.
- Proof of change: [comparison.json](comparison.json) contains raw sections, relocations, FDEs, CIEs, LSDAs and the length reload control. Regenerate with the verifier's `--write` option.
- Runtime logs: [offline.log](offline.log) includes code and LSDA bit flips and shifted fields. No captured binary executed.

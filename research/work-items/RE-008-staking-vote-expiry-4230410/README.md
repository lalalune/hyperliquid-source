# RE-008 #3928 · Which pending jail votes prevent the first removal?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 42f46792e2 plus the [jail weight checker](../RE-008-staking-jail-weights-3d6f520/)
for ELF helpers and the allocator lock. All addresses are ELF VAs. Static only.

## Observations

The [expiry trace](../RE-008-node115-staking-jailing/vote-expiry/)
connects 0x3c360f4 to 0x3d6e9d0 and removal at 0x3c361a5 to 0x3689390.
The collector calls 0x4230410 at 0x3d6eaa3. It skips an input on zero
at 0x3d6eaad and takes the first key from rsp+0x51 on success.

0x4230410..0x42306ea (FDE 0xe8cf50) takes a pointer from row+24.
On the tree path it checks count +0x2ca, descending through +0x2d0
when empty. On the ring path the index search starts at 0x42304b8,
uses no key bytes and scales the wrapped index by 64 at 0x4230527.
Missing entries reach 0x42306c9. A hit constructs two 72-byte iterator
states at rsp+8 and rsp+80 from maps 32 bytes apart. The call at
0x423069a targets 0x37c2600. A nonzero result goes to 0x42306a3 and
returns tag zero. Otherwise it marks the first iterator exhausted and
checks the second one before calling 0x37c0a80 at 0x42306c0. A nonzero
result again suppresses the key. The success path copies 20 bytes at
result+1 and sets tag one. Later keys pass through the same two scans
via 0x3d3bb60 at 0x3d6ed05.

## Interpretation and compiled comparison

[probe.rs](probe.rs) adapts the MIT iterator and Time layout from
[wave 3](../RE-001-i3928-core-logic-wave3/). The outer ring stride is
64 bytes. An opaque last word models the unused part of the tracker.
A unit-key lookup selects a pair of maps, one keyed by 20-byte signer,
one by unit. A missing pair or two empty maps allow removal. Any
timestamp greater than now prevents it. Equality permits removal when
all other proposals have elapsed. Signed days precede unsigned seconds
and fractions. These are inferred roles, including the unit-key type.
The branch and stride evidence does not identify a source-level name.

| Start | Rust bytes | Target bytes | Raw equal | Placed equal |
| --- | ---: | ---: | ---: | ---: |
| 0x4230410 | 730 | 730 | 722 | 730 |
| 0x3d3bb60 | 80 | 80 | 72 | 80 |
| 0x37c2600 | 342 | 342 | 340 | 342 |
| 0x37c0a80 | 333 | 358 | unequal lengths | open |
| 0x3d6e9d0 | 1127 | 1021 | unequal lengths | open |

Only 0x4230410 adds a staking window. The other two matches overlap
wave 3. [census.json](census.json) retains raw sections, symbols, RELA,
unwind records and hashes. [bodies.bin](bodies.bin) contains the placed
predicate. Its PLT32 fields +0x28b and +0x2b1 use the two observed
destinations with addend -4. No instruction bytes are masked. Both the
predicate and later chain reference the same two Map::try_fold symbols
in order. For all three matches the CIE is identical and the FDE range
and instructions agree after excluding the first 12 bytes and trailing
zero padding. None has an LSDA or observed vtable call.

The signer tree call is placed at 0x37c6000. The probe emits a five-byte
wrapper jumping to the std iterator. This leaves tree implementation
identity open, as well as the unit scan, its tree target 0x37cd3f0,
the outer collector and linked layout. No component gate change.
Next isolate Chain::try_fold and reserve in the collector. This build
inlines both and calls the two scans and finish_grow directly.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, pyelftools 0.33 and
rustc 1.95.0 (59807616e). The checker uses the wave 2 jailing lock
offline, ThinLTO, 16 codegen units, opt-level 3, overflow checks,
import limit 100 and inline threshold 225. Only independent tests run.

```sh
p=research/work-items/RE-008-staking-vote-expiry-4230410
python3 -B "$p/census.py" >work/vote-expiry-4230410.log
cmp "$p/offline.log" work/vote-expiry-4230410.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4230410 --stop-address=0x42306ea artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d6e9d0 --stop-address=0x3d6edcd artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x37c2600 --stop-address=0x37c2756 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x37c0a80 --stop-address=0x37c0be6 artifacts/node/115/hl-node
```

[Offline log](offline.log) covers two builds, both map representations,
missing and mixed votes, order and equality at the day, second and
fraction boundaries. Replacing <= with < changes the signer scan at
+0x56, +0x91, +0x9f, +0xab, +0x127, +0x134 and +0x140. Predicate
placement alone cannot establish that boundary. Controls reject shifted
and shortened targets, bit-zero flips at every placed byte, wrong addends,
shifted destinations and swapping the two scans.

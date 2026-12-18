# RE-008 #3928 · How many matured withdrawals reach the balance check?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 9acb202e98 plus [jail weight utilities](../RE-008-staking-jail-weights-3d6f520/)
for the locked allocator inputs, ELF data and object CFI. All addresses are
ELF VAs. Static analysis only.

## Observations

[Batch 1](../RE-008-node115-staking-identity-batch-1/) left the collector opaque.
In 0x3c3b790..0x3c3b8d5, 0x3c3b87f calls 0x3d70460..0x3d70750 before
0x3c3b8c2 calls 0x3d5dfb0. The first iterator step at 0x3d7047f
returns a tag at rsp+88. A tag other than one leads to the empty
vector (0,8,0) and iterator cleanup. On success, 0x3d7048e..0x3d704bf
sums the remaining 32-byte spans of the two optional inner iterators
at +72 and +104. The conditional stores at 0x3d70514 and 0x3d70698
depend on the outer tag and length. Each path retains the same sum
in RAX or RDX. At 0x3d70517 the starting capacity is max(sum,3)+1.
The allocation size shifts by five. The first row moves from rsp+96.
At 0x3d705b8 memcpy transfers 144 bytes of iterator state.

The loop calls the same iterator at 0x3d70606. It tests the returned
tag before comparing length to capacity. When full, it recomputes
both remaining spans and passes their sum plus one to 0x43bd910 with
alignment eight and size 32 at 0x3d706af. The jump at 0x3d706b9
appends the row after growth. Exhaustion at 0x3d70610 leads to cleanup
and publication of the accumulated length. The four cleanup calls
resolve to 0x3d904b0, including both unwind paths.

## Interpretation and comparison

[probe.rs](probe.rs) consumes maturity buckets in order and flattens
their vectors. Each row updates pending totals during iteration.
The size hint initially accounts for rows already available in inner
iterators. Future buckets can grow the output beyond both the initial
allocation and the five-request per-user admission limit. The model
follows the [completion trace](../RE-008-node115-staking-withdrawal-queue/completion-order/)
for the pending debit and zero-count removal. The time fields stand
in for a 12-byte ordered key. The production probe leaves the underflow
event external. Only tests use the counting sink.

| Full FDE start | Raw equal | Placed equal | LSDA bytes |
| --- | ---: | ---: | ---: |
| 0x3d70460 | 697/752 | 752/752 | 76 |
| 0x3d904b0 | 530/574 | 574/574 | 32 |
| 0x43bd910 | 130/142 | 142/142 | absent |
| 0x3cd4de0 | 1085/1119 | 1119/1119 | 36 |
| 0x3ce7f00 | 647/668 | 668/668 | 24 |

Only 0x3d70460 adds a staking window. [bodies.bin](bodies.bin) contains
that placed section. [census.json](census.json) retains the original
object bytes, hashes, symbols, RELA and unwind records for eight comparisons.
Placement uses the observed destinations with addend -4, no masks.
Nine PLT32 and six GOTPCREL fields occur in the collector. The checker
binds both step calls, reserve and all cleanup references to their
respective object symbols. It checks internal call destinations against
FDE starts and GOT slots against dynamic relocations. CFI comparison
omits the CIE personality displacement, FDE header through initial PC,
LSDA displacement and trailing zero padding. LSDA comparison reads
the object length from the target LSDA pointer.

The same build emits 987 versus 1046 bytes at 0x3d6b810 and 275 versus
256 at 0x3f153c0. The tree step 0x390ae50 differs at 769 bytes outside
RELA despite both bodies measuring 938. Pending entry and removal are
called by the unmatched step. Their measurements give no additional
credit. No vtable dispatch identified in the collector. The iterator,
event Location and implementation, downstream debit, allocator and
unwinder bodies, linked layout and component identity remain open.
No gate change. Next compare the exhausted-bucket branch at 0x3d6b887
and the tree call at 0x3d6b8fd against the compiled iterator.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3,
pyelftools 0.33 and rustc 1.95.0 (59807616e). The checker copies
src/node115-base/src/l1_map.rs unchanged. It uses the wave 2 jailing
lock offline for tikv-jemallocator, ThinLTO, 16 codegen units, opt-level 3
and overflow checks. Only independent tests run.

```sh
p=research/work-items/RE-008-staking-drain-collect-3d70460
python3 -B "$p/census.py" >work/drain-collect.log
cmp "$p/offline.log" work/drain-collect.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c3b790 --stop-address=0x3c3b8d5 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d70460 --stop-address=0x3d70750 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d6b810 --stop-address=0x3d6bc26 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d904b0 --stop-address=0x3d906ee artifacts/node/115/hl-node
```

[Offline results](offline.log) cover two builds, a widened row yielding
856 bytes, empty buckets, sizes through 65, wrapped and tree order,
growth across buckets, missing entries and short pending balances.
Controls reject shifted and shortened targets, bit-zero mutations at
each placed byte, incorrect addends and displaced destinations.

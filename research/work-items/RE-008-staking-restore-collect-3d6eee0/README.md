# RE-008 #3928 · Which jailed keys does restore collect after the first match?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 6216655ce6 plus this lane's [first predicate](../RE-008-staking-restore-filter-4230920/)
and [jail weight checker](../RE-008-staking-jail-weights-3d6f520/) for object
unwind parsing and the locked allocator build. All addresses are ELF VAs.
Static analysis only.

## Observations

The restore FDE 0x3c374e0..0x3c377a2 calls 0x3d6eee0..0x3d6f252 at
0x3c3765f. The collector advances via 0x37c5980 at 0x3d6ef06 and
0x3d6ef59. It passes each copied 20-byte key to 0x4230920 at 0x3d6ef4d
until one passes. Exhaustion writes words (0,1,0) at 0x3d6ef66. Success
requests 80 bytes at 0x3d6ef98 and sets capacity four and length one.
The collector copies 88 bytes of iterator and references, then steps at
0x3d6f033 and 0x3d6f048.

The later loop compares all 20 bytes against the first tree via memcmp
at 0x3d6f0c3. After a miss, the comparison at 0x3d6f127 selects a
second tree for the signed minimum word and a ring otherwise. A null
tree root skips to the append path. At 0x3d6f14b the arguments are the
output slot at rsp+248, root from map+8, height from map+16 and key at
rsp+32. The callee 0x35bdfb0..0x35be0a3 reads keys at +360, count at
+582 and children at +584. It writes tag zero on equality at 0x35be073
and one at a missing leaf edge at 0x35be09c. The zero branch at 0x3d6f158
returns to iteration. So does a zero RAX after the ring search at
0x3d6f165. The append path at 0x3d6f173 copies 4+16 bytes and reserves
one additional element of size 20 and alignment one at 0x3d6f1bb when full.

## Interpretation and comparison

The later keys obey the same two exclusions as the first. The resulting
vector contains the jailed keys absent from both active signers and retired
signers in input order. Names follow the [restore context](../RE-017-node115-restore-cstaking-prepare/).
[probe.rs](probe.rs) models the retired tree with borrowed nodes, retaining
the search result's node, depth and edge index. It makes no conversion
from a real BTreeMap into that representation. Values are layout examples.
The iterator wrapper and out-of-line search isolate the two calls. The
earlier [filter probe](../RE-008-staking-restore-filter-4230920/) emitted
a 500-byte collector. A trial with both tree walks inlined gave 984 bytes.

| Complete FDE start | Raw equal | After placement | Scope |
| --- | ---: | ---: | --- |
| 0x3d6eee0 | 833/882 | 882/882 | one new staking window |
| 0x455a9e0 | 435/455 | 455/455 | same-build ring search |
| 0x43bd910 | 130/142 | 142/142 | same-build reserve |
| 0x35bdfb0 | 239/243 | 243/243 | separate std search in this build |

[census.json](census.json) preserves raw sections, hashes, relocations,
destinations and CFI. [bodies.bin](bodies.bin) contains only the placed
collector. No masks. The collector has nine PLT32 and four GOTPCREL
fields with addend -4. All four iterator calls use one symbol. Placement
uses observed destinations and checks referenced object symbols, target
FDE starts for internal calls and ELF dynamic slots. CFI comparisons
exclude the CIE personality displacement, FDE header through initial PC,
LSDA pointer displacement and trailing CFI zero padding. The collector's
36 LSDA bytes at the target pointer agree with the object. No vtable
dispatch identified within the collector.

The direct model search is 359 bytes against 243 and includes bounds and
missing-child checks. The 243-byte std search comes from the separate
retired-record lookup, identified by the count load at +582. The first
predicate is 270 against 391. The iterator wrapper jumps in five bytes to
a 502-byte step against 534. See the separate [predicate](../RE-008-staking-restore-filter-4230920/)
and [step](../RE-008-staking-guard-3c377b0/) matches. These differences,
allocator, memcmp and unwinder implementations, outer restore and linked
layout remain open. No helper credit or gate change. Next compare the
0x3c376b8 removal loop and drop path inside the 706-byte restore FDE.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33 and rustc 1.95.0 (59807616e). The checker builds twice with ThinLTO,
16 codegen units, import limit 150 and inline threshold 200. It uses
the wave 2 jailing lock offline and runs only independent Rust tests.

```sh
p=research/work-items/RE-008-staking-restore-collect-3d6eee0
python3 -B "$p/census.py" >work/restore-collect.log
cmp "$p/offline.log" work/restore-collect.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c374e0 --stop-address=0x3c377a2 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d6eee0 --stop-address=0x3d6f252 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x35bdfb0 --stop-address=0x35be0a3 artifacts/node/115/hl-node
```

[Offline results](offline.log) include empty and all-excluded sets,
capacity boundaries through 65 keys, a wrapped ring, a two-level tree
and differences at both ends of a key. Reversing retired membership gives
886 bytes. The checker rejects a shortened or shifted target, every single
bit-zero mutation of each placed body, wrong addends and displaced calls.

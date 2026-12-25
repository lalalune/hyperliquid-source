# RE-009 #3923 ABCI populated history iterator call paths

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 513b64893925c370cdd1dcff52489979673850f4. Static ELF VAs.

## Reproduce

From the repository root with Python 3.12.3 assertions enabled,
Capstone 5.0.7, GNU binutils 2.42 and rustc 1.95.0. Only compile
the independent layout witness. Never link it or run either image.

    set -eo pipefail
    for name in history-tree-object history-tree-populated-object; do
        p=research/work-items/RE-017-node115-digest-reference-handoff/$name
        python3 -B "$p/check.py" | diff -u "$p/results.log" -
    done

## Evidence

Change types: non-ui

Proof of change: the previous comparison reached neither +0x2e
relocation. With remaining items, both IntoIter sections decrement
the count at +64 and call distinct 599-byte LazyLeafRange helpers
via PLT32 with addend -4. Each returns three words via rdi. Node
#115 combines those operations in the two 938-byte FDEs at 0x51dfbc0
and 0x51dda90 called from 0x57db080. The target caller checks the
output pointer after each step. Rust tests it within IntoIter drop.

Runtime logs: results.log records both helper bodies and all object
relocations. Object PCs for the two new sections use synthetic bases
equal to their target iterator VAs plus 0x10000000. The other three
section bodies and target bytes are checked against the adjacent
history-tree-object/results.log. No masks. Exception data references
remain unresolved. The release slot assumption is unchanged.

## Implementation and comparison

Test results: the earlier exhaustion replay still agrees byte for
byte with its log. Two builds agree on extracted sections. The
extended decoder follows the object call chain and the target loops
independently. The reference walks fixture keys in order and frees
nodes in postorder. Each step checks owner, output node, height,
index, next leaf, next height, next index, remaining count and
cumulative releases. Internal keys advance to the leftmost leaf of
the child immediately to their right. Fixture tags, indices and
lengths fit the narrow loads. Stack vectors only store zero pairs.

Each pair line gives two (height, root key count, other key count)
tuples followed by non-stack reads, releases, steps and SHA-256 of
the ordered reads and checked expected events. Across all 31 pairs
each side agrees on 21,168 reads, 1,856 release triples and 13,814
steps. Eighteen decoded changes skip a decrement or displace a node
length, parent index or child address. All fail the comparison.

## Results and limitations

Static synthetic trees through height three only. No validation of
insertion policy, unique source types, exception handling or allocator
internals. No new aligned function comparison, registration or gate.
Next check the first-tree failure edge into the second map destructor
using its actual cleanup relocation and the target LSDA.

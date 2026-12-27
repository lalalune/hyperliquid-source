# RE-006 #3911 · Published transport scope omissions

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope as published in [the identity audit](../RE-001-node115-identity-gate-scopes/missing.tsv)
at 33e378f808. These are the 28 rows with a published ownership answer and
differing bytes out of the 32 transport omissions. Four other published
omissions were already raw-equal. The 15 provisional rows are excluded.

| Source registry shard | Rows | Bytes | Fields | Raw gain |
| --- | ---: | ---: | ---: | ---: |
| fp-action-wire | 16 | 6352 | 86 | 316 |
| harness-rematch-map-writers | 2 | 1556 | 29 | 105 |
| deps-wave-3929 | 5 | 1258 | 35 | 132 |
| dep-rust-core-02 | 3 | 771 | 12 | 48 |
| dep-rust-alloc-02 | 1 | 424 | 9 | 29 |
| harness-rematch-01 | 1 | 100 | 6 | 21 |
| Total | 28 | 10461 | 177 | 651 |

The original 9,810 equal bytes become 10,461 after target-assisted
placement. Each registry row keeps its previous source, field list and
earlier history under prior_candidate. Component and dependency labels
stay unchanged. No new functions are counted and no gate changes.

## Method

[plan.json](plan.json) binds each registered source slice to its original
compiler field list. For each (offset, relocation kind, reference), a pair
names the address of a different function and its field offset. A single
hexadecimal value is the observed destination for a singleton.

The verifier chooses all 144 peer sites before reading any relocated
operand. Its inputs are the published function addresses and lengths
and the original compiler field offsets, kinds and addends. For each
object length, the field offsets distinguish roles. For example, in
the 463-byte serializer the enum name, variant and serializer call are
at +42, +49 and +72. Their 435-byte counterparts are at +36, +43 and
+66. The four serializer sizes form three address groups by splitting
the sorted starts at the two widest gaps. Each other function joins
the group of its nearest serializer. The NodeIp, Ip, variant table,
serializer, finish and decode roles use only local peers. Allocation,
deallocation, cleanup, byte-handler and other shared roles can cross
groups. Within a role, require the same relocation kind and addend,
exclude the function itself and minimize distance between starts,
breaking ties by start then field offset.

All 144 selections reproduce the peer sites in plan.json, checked as
expected results, and predict their operands from a different function.
The test reader rejects reads inside the entire function being placed.
This is a destination-blind replay of rules designed after looking at
the target. It is neither a prospective holdout nor a source-only link.
The other 33 fields retain singleton destinations measured in the node.

The verifier validates the 75 PLT32, 56 PC32 and 46 GOTPCREL fields against
the prior evidence, checks for disjoint zero placeholders and writes signed
little-endian S + A − P with A = −4. The destination must be an authenticated
registered FDE, the imported unwind PLT entry, a relative GOT slot with the
recorded callee, or one of the checked texts, tables, panic locations and
formatting objects. The three NodeIp text families each pair an Ip literal
with the variant descriptor pointing back to that exact literal. The
AlertConfig message, formatter table and invalid-length literal are distinct
from those families. No captured code is executed.

The result describes call-site operands. It does not prove independent
linkage, byte identity of callees or whole-program behavior. It does not
settle the NodeIp owner, remove the 33 foundation functions on the prior
list, classify undecided functions or address the 769 provisional bytes.
The prior audit remains a snapshot of its original commit.

## Offline checks

From the repository root with the pinned node materialized, run

```sh
python3 -B research/work-items/RE-006-i3911-transport-scope-placement/verify.py
python3 -B -m unittest discover -s tests -p test_transport_scope_placement_115.py -v
```

The scope review's clarification at 24d38e02fa distinguishes a published
assignment from a proved owner. In particular the owners of NodeIp and
AlertConfig remain unresolved. This replay uses the published table to
select the comparison set only. It cannot establish transport ownership
or justify closing the gate.

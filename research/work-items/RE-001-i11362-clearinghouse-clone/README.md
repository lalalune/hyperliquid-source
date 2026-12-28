# RE-001 #11362 · The 10,271-byte clearinghouse vector clone

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base [8cc90088d](https://github.com/lalalune/hyperliquid-source/commit/8cc90088d071d544d59ac55987538f455110ec73).
Addresses are ELF virtual addresses.

**The evidence supports risk as the probable owner under R2b.** The body at
0x5b45e30..0x5b4864f clones the vector of `Clearinghouse` records in
`Locus.cls`. It contains the row-copy logic, including the two deposit
words, ADL flag, leverage and clocks. The enclosing
[aggregate state copy](../RE-001-i11362-w06-state-copy-owner/README.md)
at 0x55ea030 is a separate ownership question.

## Evidence for the type

[The earlier state-clone work](../RE-010-node115-exchange-state-clones/README.md)
identified the stride and several member offsets. The
[ownership table](../RE-001-node115-ownership-rules/effects.tsv) still
lists body prefix `6ce0fc71abca` as undecided under R7. The new check
connects the entire field set to the named writer and tests the
independence of the copy.

* At 0x55ea0a4 the parent adds 0x7c0 to rsi. It passes the resulting
  vector to 0x5b45e30 at 0x55ea0b3. The compact state writer at
  0x5480950 takes `cls` from the same offset.
* The allocation size at 0x5b45e45, source step at 0x5b47b18 and
  destination index at 0x5b47db1 all use 0x510. The interpreter checks
  each source address and destination index. There is no second FDE
  of the same extent in the pinned image.
* [fields.tsv](fields.tsv) pairs all 19
  [named writer](../RE-009-node115-abci-clearing-checkpoint/README.md)
  calls with reads observed during the clone, including its nested
  helpers. Each row in the replay has a read intersecting each member
  span. The sample is the lowest-offset read in the first row. The
  16-byte read at 0x5b46e02 covers both deposit words. The two at
  +0x508 and +0x509 are separate one-byte reads.
* The [ownership rules](../RE-001-node115-ownership-rules/rules.md)
  put a library body with an inlined record clone under R2b when the
  complete distinctive layout is known. The existing
  [type decision](../RE-001-node115-ownership-rules/types.tsv) assigns
  `Clearinghouse` to risk at probable strength. The caller alone
  would not decide this. [owners.tsv](owners.tsv) records the proposed
  decision separately from the historical tables.

## Two generations of copies

[verify.py](verify.py) uses the repository's static instruction
interpreter. It authenticates both synthetic inputs from the
[named checkpoint packet](../RE-009-node115-abci-named-checkpoint/README.md).
The reader at 0x422e674 and restore at 0x3c2e860 produce the compact
state. The capture is never run as a process.

The mixed input has a populated row, an alternate row with all fields
distinct from the first, and 19 more rows. Each of those changes
exactly one named member from the first row. Both Main and Hip3
variants occur. These are serialization fixtures, with no claim that
the combinations could arise through accepted actions.

The interpreter calls the clone, checks the original allocations for
changes, installs the new vector header and invokes the whole-file
writer. During the `cls` write, reads from any tracked original
allocation fail. Other fields of the file keep their original storage.
The row writer visits each new row and all 19 fields in order.

The first writer reads 747 of 808 new allocations. The other 61
are 52 bytes each. A second clone therefore runs with all original
allocations still blocked. It reads all 808 first-generation blocks.
The second writer is denied both earlier generations. Both writes
give the same 89,130 bytes as the input, SHA-256
`af8499856bdfe44ab32bef33fce4b68c03c184769f733d317f4ea4b6bdcc2693`.
The empty case returns an empty vector with address 8 and makes no
allocation.

## Controls and limits

* Restoring the original vector header trips the guard. In a separate
  check the vector itself remains new, but the first row's metadata
  pointer at +8 is redirected to the original allocation. The guard
  must report a read inside that specific nested block.
* A scratch instruction change redirects the leverage load at
  0x5b47044 from +0x509 to +0x508. Only `max_withdraw_leverage`
  changes in the single-row output, from 7 to 1. The original capture
  remains read-only.

The allocation checks concern the traced data reads and these fixtures.
They do not prove equivalence for every possible collection shape,
allocator, error or cleanup path. No independent compiler body is
claimed. No registered window, inventory denominator or gate changes.

## Reproduction

From the repository root with Python 3.12, the pinned input and the
existing interpreter dependencies available offline, run

```sh
p=research/work-items/RE-001-i11362-clearinghouse-clone
(cd "$p" && sha256sum -c MANIFEST.sha256)
python -B "$p/verify.py"
python -B tests/test_clearinghouse_clone_owner_115.py -v
```

[Offline log](offline.log). The next comparison is the compiler's
per-row control flow, particularly the transition between the two
`moh` variants.

## Repeated schemas and representation changes

A separate six-row checkpoint starts with two identical Hip3 rows and
ends with a third. Its three Main rows have 0, 64 and 65 recent open
interest entries, with 0, 11 and 12 capped assets respectively. This is
a synthetic ownership test. The reader and both generations produce
the following shapes.

| Main entries | Recent OI at row +0x380 | Storage at +0x388 | Cap set root at +0x3d0 |
| ---: | --- | ---: | ---: |
| 0 | empty | no allocation | no allocation |
| 64 | contiguous | 1,024 bytes | 104 bytes |
| 65 | tree | 288-byte root | 200-byte root |

The compare at 0x5b4722c reads the word at +0x378. The high-bit
sentinel takes the Main path through 0x5b4723f, where the next word
selects the map representation. For the 65-entry case 0x5b47276
calls 0x52165b0. Both clone generations follow that edge. Hip3 goes
to 0x5b47283. Each of the three Hip3 rows has a separate 176-byte
schema at +0x4a0, with distinct name and full-name storage.

Substituting a sibling's identical name pointer in the first copy is
invisible in the complete serialized file. The ownership check rejects
it. After restoring the pointer, changing the first name from abc to
xyz changes precisely that member in the whole-file comparison. The
original schema names and the detached second file stay unchanged.
The first Hip3 row has no universe allocation, so the old-source
control targets its schema box. The 21-row case still tests the
universe pointer. These paths establish the observed shapes for
the fixtures only.

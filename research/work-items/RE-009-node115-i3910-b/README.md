# RE-009 #3910 · Do the archive hash stores consult the pending tree?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed through 45bdeafe4ff102700e1fd6186ba8396f6b380345. ELF virtual addresses, exclusive ends.

The supplied lalalune #3910 remains valid with a stale checklist. Current catalogue
entries cover 0x25d3f20, 0x59ffa30, 0x4468e30 and 0x57c6530. The two stores
below and both lookups have no window at this revision. Storage identity remains
open. No hosting query was made. The seed catalogue has no inferred addresses.

[Archive forwarding](../RE-009-i3910-archive-forward/README.md) left the
0x51ebd90 lookup and whether constructors enable tracking unresolved.
[Vacant scans](../RE-009-i3910-vacant-scan/README.md) studied three different
state tables. This packet connects both archive routes to their own lookup
bodies, resolves their implementation bindings and distinguishes the fresh
route from conditional tracking, including a zero increment on the submit path.

## Observations

| Kind | Group offset | Router | Forward site → store | Store site → lookup |
|---|---:|---|---|---|
| 21 EvmTxs | 0 | 0x57c58d0 | 0x5b57973 → 0x57c5120 | 0x57c52b0 → 0x51eb7f0 |
| 22 EvmBlockNumbers | 248 | 0x57c6110 | 0x5b57909 → 0x57c49f0 | 0x57c4b9b → 0x51ebd90 |

Group constructor 0x5b57a00 passes 21 and 22. The router mask 0x031ffeff
misses both bits and 0xe00100 accepts both. Whether the load from 0x64f01d8
is zero or the initialization call returns normally, both unsigned comparisons
against 20 lead to clearing eax. The qword at stack +56 goes to output +0.
The byte saved at stack +48 goes to +64. In particular the separate low byte
saved at stack +12 before clearing eax is **not** the output flag. See
0x57c599c..0x57c59a9 and 0x57c61dc..0x57c61e9. The group copies the
248-byte results from stack +176 and +424 at 0x5b57ab2 and 0x5b57ac9.

On non-null input values, 0x57c516b and 0x57c4a3e require dword +0 equal
to one for lookup. The fresh zero path clears ebp or r15d. Assuming unchanged
route fields and normal encoding, batch put then reaches DBCommon::write
at 0x58287c0 through the null-entry branches 0x57c5609 and 0x57c4ebb.
This is conditional on reaching the store and completing the intervening work.

When enabled, the tree starts at table +8. The lookup receives an entry
descriptor in rdi, table +32 in rsi and the 32-byte key address in rdx.
Relative to rsi, +24 supplies the shared handle and +32 the kind, agreeing
with table +56 and +64. Both 1,438-byte FDEs decode through their ends.
All 300 instruction pairs agree outside 41 four-byte direct-call and RIP
displacements, and each pair resolves to the same VA. Local jumps compare
raw. This is a target-to-target comparison with no independent byte credit.

* At 0x51ebda4 a zero first word selects existing node +8 and index +24
  from the descriptor, returning node +352 +16 times index. The vacant
  path calls 0x57c4870 for seek and 0x57c4710 for prefix comparison.
  The log binds seek, valid, key and next through ELF RELATIVE slots to
  registered RocksDB wrappers. Nonempty insertion calls 0x4c439f0 with
  tag in rcx and count in r8. An empty tree allocates 544 bytes, with
  length at +538 and value words at +352 and +360 for slot zero.
* A short or mismatching key ends the run. Exact and longer prefix matches
  count. Both archive kinds pass the exact-hit continuation at 0x51ebfdb.
  With no exact hit the tag clears directly. With a hit the first mask
  misses and the second mask hits at 0x51ec0ce..0x51ec0eb, also clearing
  the tag. Thus either vacant result leads to batch destruction after put.
* Existing tag 1 submits directly. For tag 2 the earlier setne at 0x57c52dd
  or 0x57c4bc8 saved **zero**, so the saturating add writes the original
  count and submits. Tag 0 destroys without submission. These are inferred
  tracking semantics for valid tags, not evidence of later enablement.

## Evidence

- Change types: non-ui
- Proof of change: [check.py](check.py) checks indexed FDE extents, target
  hashes of registered implementations, actual edges and decoded decision
  slices against [route.rs](route.rs). No registerable compiled window.
- Test results: 24 agreements and four divergent controls. The mutations
  change the constructor threshold, count predicate, submission predicate
  and one key-builder destination in memory only. Both initialization paths
  are checked per kind. Linux x86-64, Python 3.12.3, Capstone 5.0.7,
  pyelftools 0.32, rustc 1.95.0 (59807616e). make doctor passed.
  make verify stopped at the pre-existing tools/elf_index.py packet digest.
- Runtime logs: [offline.log](offline.log) gives tag, count and submit bit
  on both sides. Minus one denotes bypass. Run from the checkout root.

```sh
bash research/work-items/RE-009-node115-i3910-b/replay.sh
```

The script runs rustc +1.95.0 --edition=2021 -Dwarnings on route.rs,
then python3 -B on check.py with the model executable. Only independent
Rust runs. Static branch slices take iterator rows, comparison results and
normal returns as fixtures. The count increment and flag merge are modeled
directly. No full instruction simulation, long-run timing above 5,000 rows,
later route mutation, failure cleanup, real database durability or whole-store
identity is established. No edits to registries, gates or shared code.

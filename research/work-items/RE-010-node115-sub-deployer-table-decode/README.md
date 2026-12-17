# RE-010 #3920: What does the #115 sub-deployer table decoder do with actions that arrive out of order or twice?

- Component ID: `dex-registry` (issue #3920).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `08278252b00094d0dbca16969c9971b8c3ad688a` (origin/main when
  the trace began). No reference source was used. Revised at
  `915180926b5a0cb401a0cbf1a5bbe83cf34076b1` after review of `f885be1b3`: the Rust replay gave every
  entry a distinct one-address set, so it never ran the empty-set inputs #115 ran on. It now replays
  every record with empty sets as well, and two more Rust mutations are listed. The #115 records
  (`oracle.tsv`) are unchanged.
- Claim status:
  - Observation: the static anchors and FDE extents in [`validation.txt`](validation.txt) and the
    records in [`oracle.tsv`](oracle.tsv). Each record comes from running `0x2da2f60`, or one of
    its twins `0x3cb9cd0` and `0x4db1490`, with the code it reaches, from their own bytes in
    `tools/x86_115.py`. The interpreter only reads the ELF; the captured node is never executed.
  - Inference: the role names (insertion sort, driftsort, VecDeque conversion, element drop,
    B-tree drain), the 32-byte element layout (action byte at +0, `BTreeSet<Address>` root, height
    and length at +8, +0x10 and +0x18, from the drop loop at `0x281b660..0x281b6ff`), and that
    `0x3cb9cd0` and `0x4db1490` serve other deserializer instances. Their callers are listed but not
    traced to a `Hip3Schema` visitor.
  - The Rust method is independently written and only compared with the oracle.
- Scope included:
  - the `Hip3Schema` field visitor `0x1af49d0` case for field 6 (`sub_deployers`), its decoder
    `0x1b56d40`, the sequence visitor `0x281b430` and the map visitor `0x279a260`, statically;
  - the table builder `0x2da2f60` and its twins, run on Vecs of 0 to 46 elements, with their
    insertion sorts, the shared driftsort (`0x36f4870`, `0x3e453f0`, `0x427ae00`, `0x4365620`,
    `0x43a8460`), their VecDeque conversions and element drops.
- Scope excluded:
  - the element decoder `0x1a996a0` (action names, `hip3Star` sub-map, address text, the address
    set) and the MessagePack reader around it;
  - the B-tree form (`0x23b4510`) for more than 64 entries, which a table of distinct actions
    cannot reach (23 actions);
  - non-empty address sets, the runtime insert path that grants a sub-deployer, and any progress
    gate.

## Answer

The decoder sorts the table and rejects repeated actions; it never keeps the wire order.
This answers the next question of `RE-010-node115-dex-disable-precedence/authorization-emulation`.

`0x1af49d0` jumps through table `0x562f7c`; entry 6 is `0x1af4fe9`. A second `sub_deployers`
key raises the duplicate-field error (`0x1af4ff9` to `0x1af73ff`, name at `0x5c891e`); otherwise
`0x1af500e` calls `0x1b56d40`. A MessagePack map goes to `0x279a260` (`0x1b56e75`), an array to
`0x281b430` (`0x1b56f23`). The bytes before "duplicate key" read "a map or a sequence of tuples"
(`0x5f7437`); which expecting function uses them is not traced.
Both visitors collect 32-byte elements into a Vec and call `0x2da2f60` (`0x279a453`, `0x281b5b2`).
The sequence visitor stops at element tag 0x17 (`0x281b534`).

`0x2da2f60(out, vec)`:

| step | code | effect |
| --- | --- | --- |
| fewer than 2 | `0x2da2f83` | no sort |
| sort | `0x2da2fed` | below 21 entries: insertion sort `0x26d1fd0`; else driftsort via GOT `0x64e8308` |
| order | `0x26d203c..0x26d206c` | rank `k < 8 ? 15 : k - 8`, ties of rank 15 by the raw byte |
| duplicates | `0x2da302d..0x2da305c` | neighbours with the same rank (for rank 15 also the same byte): out = 0x8000000000000001, the elements are dropped and the buffer freed |
| table | `0x2da3099` | at most 64 entries: VecDeque, shrunk to its length (head 0); more: B-tree (out word 0 = 2^63) |

Both visitors turn 0x8000000000000001 into the error "duplicate key" (`0x5f7454`, `0x281b72e`,
`0x279a61d`). The decoded table is therefore in the order that the binary searches `0x4552d70` and
`0x35bf6c0` require: tags 8..=22, then the hip3Star tags 0..=7. The records show it for raw,
reversed, rank-ordered and shuffled inputs. Each element's address set stays with its action.
Every repeated action is rejected, whether its copies are adjacent, apart, hip3Star or outer
actions. That covers 46 entries (each action twice) and a repeat after 21 entries (driftsort).

`0x3cb9cd0` and `0x4db1490` are 487-byte twins with the same duplicate-check bytes, called from
`0x372dcf0`, `0x3760a20`, `0x3781530`, `0x3786220`, `0x3799ac0` and from `0x598b020`, `0x59a4bc0`,
`0x59ac370`. All 22 records are equal for the three copies. The other callers of `0x2da2f60` are
`0x27c09e0`, `0x27ed200` and `0x2811220` (called by `0x1b56d40` at `0x1b57238`).

## Evidence

`verify.py` checks the FDE extents and body SHA-256 of the 20 functions it runs, 14 instruction
anchors decoded from their bytes, the three strings, jump-table entry 6, the five direct callers of
`0x2da2f60` and the twins' duplicate-check bytes. It then runs 22 vectors on each copy:

| vector | input tags | #115 |
| --- | --- | --- |
| empty, single-star, single-outer | `-`, 5, 14 | kept; no sort |
| rank-pair, raw-pair | 8,0 and 0,8 | 8 then 0 |
| star-pair, outer-pair | 7,0 and 22,9 | 0 then 7; 9 then 22 |
| raw-20, raw-21, raw-23 | 0..19, 0..20, 0..22 | 8.. first, then 0..7; insertion sort, driftsort, driftsort |
| reversed-23, rank-23, shuffled-23, shuffled-12 | permutations | the same rank order |
| spare-capacity | 3,9,1,20,0 in a Vec of 30 | 9 20 0 1 3; realloc 960 to 160 bytes |
| dup-outer, dup-star, dup-apart, dup-mixed | 9,9; 3,3; 3,10,15,3; 8,0,8 | duplicate key |
| dup-22, dup-24, dup-all-46 | 0..20 + 4; 0..22 + 4; 0..22 twice | duplicate key (driftsort) |

## Negative controls

- **Code bytes:** 8 of 8 single-byte patches in copy 1 change records:
  - sort threshold 2 -> 3: 6/22;
  - driftsort threshold 21 -> 24: 6/22 (the sort column);
  - duplicate-check rank offset 8 -> 7 (previous entry): 9/22;
  - duplicate-check star rank 15 -> 14: 9/22;
  - duplicate-check rank compare `jne` -> `je`: 13/22;
  - B-tree threshold 64 -> 16: 6/22 (the B-tree builder is not run, so these records halt);
  - insertion-sort rank offset 8 -> 9 (current entry): 4/22;
  - insertion-sort star rank 15 -> 14: 3/22.
- **Twins:** copies 2 and 3 must give the same records as copy 1.
- **Digest:** `verify.py` refuses an input with another digest.
- **Rust:** `mutate.py` changes one rule at a time in a scratch copy of the crate. All 7 mutations
  fail the replay: the last or the first repeated entry kept, the raw tag order, hip3Star tags
  first, hip3Star tags in descending order, entries with empty sets dropped, and repeated actions
  accepted when their sets are equal. The last two pass a replay that uses only the marker sets;
  the empty-set pass fails them at `single-star` and `dup-outer`.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-sub-deployer-table-decode/verify.py
sh research/work-items/RE-010-node115-sub-deployer-table-decode/replay.sh
```

## Implementation and comparison

`src/dex-registry/src/sub_deployers.rs` adds `SubDeployers::from_entries`, which builds the table
from decoded `(action, addresses)` entries in any order and returns
`SubDeployerTableError::DuplicateKey` ("duplicate key") when an action repeats. The order comes
from the existing `Ord` of `Hip3DeployAction` (`0ef4c7c8e`), which equals the rank order above.

`src/dex-registry/tests/sub_deployer_table_decode_emulated.rs` replays all 22 records twice. The
first pass gives every entry an empty address set, the inputs #115 ran on: repeated actions then
have equal sets, and every kept entry has an empty set. The second pass gives each entry its input
position as the one address of its set, standing for the marker #115 carried in the height word, so
each set is followed to its place. For each record both passes check the rejection and its text, or
the table order with each action's address set, and that `SubDeployers::encode_msgpack` writes the
elements in that order.

## Results and limitations

- The Rust table has no capacity or ring head, so the shrink to the table length and head 0 are
  not modelled.
- Address sets in the vectors are empty, with the marker in the unused height word; the drop of
  non-empty sets on rejection is not exercised.
- The element decoder `0x1a996a0` is not run, so how an unknown action name or a malformed address
  fails is open, and `from_entries` takes already-decoded actions.
- **Next question:** which code inserts a granted sub-deployer into this table at run time, and
  does it keep the rank order and drop empty address sets as `SubDeployers::revoke` assumes?

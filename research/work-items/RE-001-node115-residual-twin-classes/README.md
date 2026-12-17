# RE-001: twin classes inside the uncompared FDE residual of node #115 (census, partial)

- **Task:** RE-001 (#115 function map), audit issue #3929. It measures how many distinct bodies the uncompared residual holds. No window, denominator or gate changes.
- **Target:** Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never executed.
- **Input:** `residual.tsv` of [RE-001-node115-fde-residual-ledger](../RE-001-node115-fde-residual-ledger/README.md) (registry `669b7cdf0`: 51,265 uncompared extents, 50,025,188 B). Capstone 5.0.7. About 70 s.
- **Bounded question:** how many of the uncompared extents repeat one another apart from position-dependent operands?

## Method

`classes.py` decodes each uncompared extent and zeroes (a) the rel32 of every direct call, jmp and jcc, and (b) every RIP-relative disp32. All other bytes are kept. Extents with equal length and equal normalized bytes form one class. A class with two or more members is a twin class. All 51,265 extents decode exactly to their FDE end (0 undecoded).

## Observations

| Measure | Extents | Bytes |
| --- | ---: | ---: |
| Uncompared residual | 51,265 | 50,025,188 |
| Distinct normalized bodies | 23,384 | 30,070,851 |
| Singletons | 13,568 | 20,412,654 |
| Twin-class members (9,816 classes) | 37,697 | 29,612,534 |
| Repeats beyond the first member of each class | | 19,954,337 |

Class sizes: 4,434 classes of 2 members, 3,109 of 3, 715 of 4, 512 of 6, and 468 classes with 10 or more members. The largest class has 317 members. The largest bodies include a 60,709 B pair (0x1850600, 0x4827e70) and a 21,668 B triple (0x141ff10, 0x1441bc0, 0x5bc6d00). `twin-classes.json` lists every twin class, ordered by total bytes.

Cross-check (`offline.log`): `objdump -d` of 0x17c8e20 and 0x17c97f0 (2,511 B each, members of one 24-member class) gives 635 instructions each. The two listings are identical once hex addresses are replaced, and `cmp -l` counts 89 differing raw bytes.

`followups.py` (at `9f462a3c4`, logged, not pinned): since the census, 640 twin classes have every member registered. 155 classes have a member registered with an exact extent while other members have no window starting at them: 766 members, 110,789 B. Those are candidates for the FDE-twin procedure used in [RE-001-node115-foundation-fde-twins](../RE-001-node115-foundation-fde-twins/README.md). Nothing is registered here.

## Open classes: dated work list (`priorities.py`)

`priorities.py --write` (at `b926ab00ff`) ranks twin classes with no member overlapped by any registered node #115 window, by member count times size, and writes the top 100 to `priorities.json` with the commit. Like `followups.py`, it depends on the registry, so it is a dated work list and not pinned evidence.

At `b926ab00ff`: 8,222 of 9,816 classes are open (29,122 extents, 25,206,733 B). The top 100 open classes hold 3,301,891 B. By the Location label of the first member, 2,217,190 B reference `rmp-serde` `decode.rs`, 717,579 B other vendored crates, 342,970 B no `.rs` path, and 24,152 B first-party paths. The largest are an rmp-serde decode pair of 60,709 B (0x1850600, 0x4827e70) and an alloy-trie hash-builder triple of 21,668 B (0x141ff10). The class with the most members among the top 100 has 69 members of 666 B (first 0x211e860, no Location path).

Inference: the largest single block of repeated residual code is rmp-serde `Deserialize` monomorphizations of large node structs. One harness that rebuilds a struct decoder could close every member of its class, with relocation proofs for each member. This belongs to the RE-002 dependency-replay lane.

## Inferences

- About 40% of the residual bytes (19.95 MB) repeat another residual body apart from masked operands. Once one member of a class matches compiler output, its siblings can be closed by relocation proofs alone. A source-level reconstruction is not needed again for each sibling.
- A function-count denominator taken from raw FDE extents overstates distinct code. Both counts should be reported: 51,265 extents and 23,384 normalized bodies at this snapshot.

## Unknowns and limits

- Equal normalized bytes do not prove the same source function. Different generics often compile to identical code, and the masked operands (call targets, data addresses) are exactly what tells them apart.
- Internal branch displacements are masked as well, so two bodies that differ only in a branch target would merge. No such case is known; the objdump sample shows equal internal offsets.
- The census is pinned to the ledger snapshot at registry `669b7cdf0`. Windows registered later still appear here as residual; `followups.py` reports them against the current registry.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-residual-twin-classes/classes.py            # recompute and compare
python3 -B research/work-items/RE-001-node115-residual-twin-classes/classes.py --write
python3 -B research/work-items/RE-001-node115-residual-twin-classes/followups.py          # against the current registry
python3 -B -m pytest -q tests/test_residual_twin_classes_115.py
```

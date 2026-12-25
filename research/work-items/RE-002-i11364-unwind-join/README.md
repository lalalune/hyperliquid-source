# RE-002 #11364 · One state for each unwind record of node #115, joined by address

- **Component ID**: all; every row names the owner of its function
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Source commit / reference commit**: none; inputs are the catalogue `research/catalogue/byte-coverage.json` with SHA-256
  `c95b2f60be12ae2a5a42c68957af21ec40c9feb86a145f788a4d680e3cd1efa1`, the committed unwind ledgers, the data windows and the owner table
- **Claim status**: observation, except the owner names, which carry the rules of
  [RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md)
- **Static only**: the node is parsed, never executed. No window is registered and no gate changes.

## Question

#11364 asks to join the registered addresses and extents to the unwind results, and to list what is missing. Which of the
135,313 unwind records have a result, which are open, and which component owns the open ones?

## Result

| State | Functions | FDE bytes | Tables | Table bytes |
| --- | ---: | ---: | ---: | ---: |
| equal-bytes | 127,523 | 7,168,312 | 47,209 | 2,186,336 |
| equal-record | 1,217 | 87,672 | 707 | 53,010 |
| padding | 268 | 19,772 | 194 | 7,961 |
| table-differs | 9 | 700 | 9 | 393 |
| frame-differs | 4 | 312 | 4 | 110 |
| program-only | 382 | 31,436 | 284 | 32,698 |
| no-result | 4,424 | 354,068 | 3,017 | 201,647 |
| not-compared | 1,486 | 141,408 | 1,258 | 185,183 |
| All | 135,313 | 7,803,680 | 52,682 | 2,667,338 |

- **equal-bytes**: a relocation-qualified window spans exactly the function, and its record is registered compiler output.
  [join.py](join.py) compares these bytes with the node again, link fields included.
- **equal-record**: a committed ledger has the node's record from a rebuild by hash. The bytes are not all registered.
- **padding**, **table-differs**, **frame-differs**: the best rebuild differs from the node in that part.
- **program-only**: no ledger has the record, but a `verify.py` packet committed the call-frame program, the augmentation and the
  exception table of its compiled object, and join.py finds all three equal to the node. Those records hold neither the padding at
  the end of the FDE nor the other CIE fields, so these functions stay open: a rebuild that keeps the record would close them.
  Such a packet writes the values from its object only when it is built again; this packet did not build them again.
- **no-result**: the code is compared, but no rebuild gave its record.
- **not-compared**: no relocation-qualified window spans the function. 1,445 have no window, 41 have one with other differences.

[open.tsv](open.tsv) lists all 6,573 records that are not equal: start, end, state, bytes of the FDE and of its table, owner,
and the state of the code. [summary.json](summary.json) has the counts for each owner. Sizes are whole records: the FDE with its
length field and padding, and the table without the zero bytes after it.

**Do not read `equal` as more than it is.** The binding is the function's code, not its call targets.

## For the component lanes

```sh
python3 research/work-items/RE-002-i11364-unwind-join/join.py --component component:risk
```

This prints the open records of one owner for the current checkout, not for the committed snapshot. `summary.json` has the
names of all owners.

## Controls

`join.py --self-test`: no code window, a window one byte short, a window with other differences, a missing verdict, a data window
one byte short, and a function start one byte off are each refused as equal. A committed program or table with one bit changed is
refused too. Output: [offline.log](offline.log).

## Reproduce

```sh
p=research/work-items/RE-002-i11364-unwind-join
git lfs checkout research/work-items/RE-001-node115-function-owners/owners.tsv.gz
python3 $p/join.py          # 20 s; says what moved if the registry is newer than the list
python3 $p/join.py --self-test
python3 -m unittest tests.test_unwind_join_11364
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Limits

- The catalogue is generated and lags the registry. A window that it does not have yet counts as not compared.
- The list is a snapshot. [RE-002-i11364-uncompared-records](../RE-002-i11364-uncompared-records/README.md) lists the functions
  without a comparison from the same catalogue rule, without owners and without the states of compared functions.

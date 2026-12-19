# RE-001-i3929-audit-remeasure: which #3929 status figures have changed since `b7afab2696`?

- Component ID: none (whole-target acceptance audit, #3929 "Status" section)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: measured on origin/main `77f62e5459` (+ lane commit `5298d1b71f`, which touches no input below). Issue figures are from `b7afab2696`
- Claim status: observation (counts over committed inputs, bound to the #115 ELF)
- Scope included and excluded: the numbered figures in the issue's Status bullets and its list of 14 size mismatches. Not re-derived:
  the 1,451/19 linked-body measurement (needs an `hl-node` build), the inventory columns of the component table, and the
  area 2 and 3 counts, which belong to #11387-#11391. This packet requests no gate and edits no issue text.

## Method

`measure.py` applies one fixed method to `research/progress.json` (gates) and `research/catalogue/byte-coverage.json` (bytes), the
two files the issue names as its sources:

- Gates are counted per component in `progress.json` over `mapped`, `built`, `behavior` and `identity`.
- `.text` figures come from `totals.node115` and the size mismatches from `extent_mismatches`.
- First-party figures are the sums over the catalogue's 23 `components` rows. Non-`.text` figures come from `data_totals` and
  `data_sections`.
- The 14 addresses the issue names are looked up in `extent_mismatches` and `windows`.

The catalogue is bound to the target before any figure is used. The script hashes `artifacts/node/115/hl-node` (SHA-256 must be
#115) and reads its section header table. The catalogue's digest, `.text` size (83,719,936 B) and file size (105,896,032 B) must
equal the ELF's. The `.rodata` (7,792,192 B) and `.data.rel.ro` (964,136 B) sizes come from the ELF.

**Calibration.** `measure.py --baseline b7afab2696` runs the same method on that commit's two input files (`git show`). It
reproduces every figure the issue quotes: 70/92 gates (23/23/23/1), 55,178,039 compared and 53,154,109 raw-equal `.text`
bytes, 14 size mismatches, 16,997 first-party windows with 12,970,907 B compared and 12,271,390 B raw-equal, and 0 non-`.text`
windows. All 14 named addresses were size mismatches at that commit. So each difference below is a change in the inputs, not
a change of method.

## Result at `77f62e5459`

| Figure (issue Status section) | Issue, `b7afab2696` | Now | Changed |
| --- | ---: | ---: | --- |
| Gates set | 70/92 (23 mapped, 23 built, 23 behavior, 1 identity) | 70/92 (same) | no |
| `.text` bytes compared | 55,178,039 / 83,719,936 (65.9%) | 68,439,430 (81.75%) | yes |
| `.text` bytes raw-equal | 53,154,109 (63.5%) | 65,583,422 (78.34%) | yes |
| `.text` windows | 111,746 | 126,821 (69,852 raw-equal) | yes |
| Windows with a size mismatch | 14 | 51 | yes |
| First-party windows | 16,997 | 22,976 | yes |
| First-party bytes compared | 12,970,907 | 19,396,318 | yes |
| First-party bytes raw-equal | 12,271,390 | 18,295,395 | yes |
| Bytes outside `.text` in the registry | "No byte outside `.text`" | 6,542,661 of 22,176,096 non-`.text` file bytes, 16,461 windows, all raw-equal | yes |
| Unwind starts with a window | not quoted | 126,802 / 135,313 | n/a |

Non-`.text` by section: `.rodata` 6,538,805 / 7,792,192 B in 16,381 windows, and `.data.rel.ro` 3,856 / 964,136 B in 80 windows
(1,488 relocation bytes). No other section has a window.

**The 14 named size mismatches.** 10 are still size mismatches: `0x2a64130`, `0x2b905a0`, `0x5ab2680`, `0x5ab2e60`, `0x5ab4390`,
`0x2b788e0` and `0x4772530` (transport and node-runtime), and `0x24e5d00`, `0x29f9d30` and `0x2951bf0` (risk). 4 now have
same-extent windows:

- `0x5ab5be0` (`node115-fp-chunk-write-5ab5be0`) and `0x2b7a290` (`node115-fp-greeting-write-2b7a290`) are raw-equal.
- `0x2a15d80` and `0x2a17750` (`node115-dcopy-*`) are relocation-qualified but not raw-equal.

41 of today's 51 mismatches are not in the issue's list. By component the 51 are: risk 20, fees 8, foundation 6, staking 5,
transport 5, abci 3, node-runtime 2, action-wire 1, assets 1. The full list is in `measurements.json`.

First-party windows per component, the issue table's "First-party windows" column, are in
`measurements.json` → `figures.first_party_windows_by_component`.

**The catalogue lags the registry.** The committed `byte-coverage.json` was last regenerated at `35af295b31`. `make catalogue-check`
currently fails on main with `ValueError: Unknown dependency attribution`, which I reproduced with all lane changes stashed. Since
then the sharded registries (`research/byte-windows*`, `research/data-windows*`) have gained 159 windows that are not in the
catalogue, 107,983 B of `.text` extent before recomparison, and dropped 23 that it still lists. The figures above are the
catalogue's, as the issue's were. They will move when the catalogue is regenerated.

## Reproduce

```sh
p=research/work-items/RE-001-i3929-audit-remeasure
python3 $p/measure.py --baseline b7afab2696   # needs that commit in the clone
python3 $p/measure.py --self-test
python3 $p/measure.py --check
(cd $p && sha256sum -c MANIFEST.sha256)
```

`--check` requires exact equality with `measurements.json` while the two input digests recorded there are unchanged. After the
inputs move it prints the changed figures and still verifies the #115 binding. Six negative controls are rejected:

- a flipped `.text` byte (the digest is no longer #115);
- a catalogue bound to a foreign digest;
- a catalogue `.text` size that differs from the ELF;
- a duplicate JSON key;
- a flipped gate (the count changes);
- a perturbed issue figure (detected as a divergence).

Raw output is in `offline.log`.

## Limitations

- These are registry and catalogue counts. They are not component completion, and per the issue's own note they describe packet
  builds, not the delivered `hl-node`.
- "Raw-equal" includes windows with placed operands and reused bodies, per the owner decision of 2026-12-17 that the issue cites.
- Not re-derived here: the 19 of 1,451 linked first-party functions with #115 bytes, which needs `linked_bodies.py` on a fresh
  `hl-node` build. That is the next bounded step.

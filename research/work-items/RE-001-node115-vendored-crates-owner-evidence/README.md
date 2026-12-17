# RE-001: are the 7,085 functions allocated to vendored crates dependency code?

- Component: dependencies (vendored crates). Issue: #3929.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for the references, inference for the sides. No gate, window or denominator changes.

The work allocation of 2026-12-17 gave the vendored-crates lane 7,085 functions (8,671,888 bytes) because their
neighbours are dependency windows. [functions.tsv](functions.tsv) records, for each, which rule decides whether it is
dependency or first-party code, and what the function itself references. The rules and their order are in
[inventory.py](inventory.py); it reuses the scanner of `RE-001-node115-foundation-owner-evidence`.

## Result

| Side | Functions | Bytes |
| --- | ---: | ---: |
| dependency | 3,225 | 3,746,698 |
| first-party | 756 | 729,978 |
| undecided | 3,104 | 4,195,212 |

| Rule | Dependency | Bytes | First-party | Bytes |
| --- | ---: | ---: | ---: | ---: |
| `registered`: a window with this extent is registered | 670 | 576,046 | 303 | 119,489 |
| `fp-location`: a panic Location in first-party source | | | 86 | 234,904 |
| `map-reader`: loads the base map visitor text | | | 3 | 1,984 |
| `shape`: same masked instructions as registered windows of one side | 264 | 174,925 | 108 | 65,924 |
| `location-set`: same Location records as registered windows of one side | 1,912 | 2,438,717 | 256 | 307,677 |
| `crate`: only Locations of crates whose registered windows are 98 % dependency | 175 | 428,226 | | |
| `neighbour`: pointer-table neighbours or address takers are all dependency | 204 | 128,784 | | |

So 756 functions (730 kB) in this allocation are first-party code or first-party generics, and between 3,225 and
6,329 are dependency code. The undecided part is mostly `open` functions with no Location or text (2,082, 1.25 MB),
derived decoders that load a named type text (221, 1.27 MB), and `serde_json`, `rmp-serde` and `serde_core` functions
whose Location sets occur in registered windows of both sides or in none (607, 1.27 MB).

## How far to trust the sides

Each rule was applied to every registered whole-function window of node #115 (115,801 at the snapshot) while that
window was left out. Bodies with the same exact shape do not vote for each other.

| Rule | Right: dependency | Wrong: first-party called dependency | Right: first-party | Wrong: dependency called first-party |
| --- | ---: | ---: | ---: | ---: |
| `fp-location` | | | 1,249 | 22 |
| `map-reader` | | | 1,368 | 0 |
| `shape` | 44,080 | 335 | 3,544 | 216 |
| `location-set` | 6,577 | 36 | 430 | 31 |
| `crate` | 1,064 | 4 | | |
| `neighbour` | 7,671 | 92 | | |

A dependency verdict is right 98.8 to 99.6 % of the time, a first-party verdict 93 to 100 %. The registered windows are
not a random sample of the binary, so the rates here may differ. Callers and callees were tested too and left out:
a unanimous dependency caller set is right for 94 % of windows and a unanimous callee set for 90 %.

The 22 dependency windows that `fp-location` calls first-party were checked one by one. None is mislabelled: each is a
sysroot or Tokio generic (`LocalKey::with`, `Vec::from_iter`, `Map::try_fold`, a timeout poll) instantiated with a
first-party closure that holds the Location. Rows that cite only `z_forks/` Locations are treated as library code; 17
registered `bincode-fork` windows are of that kind.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-vendored-crates-owner-evidence/inventory.py
python3 -m unittest tests.test_vendored_crates_owner_evidence_115
```

Needs Capstone 5.0.7. The default run rechecks every extent, kind, crate list and shape against the target, and six
corrupted rows must be rejected ([offline.log](offline.log)). The sides come from the registry and are a snapshot;
`--write` refreshes them and the hold-out counts in [records.json](records.json).

## Next

A dependency count for this lane can be recorded only once the 3,104 undecided functions are resolved. The named-type
decoders need the rule that decides whether a derived visitor inlined into a library function is library or
first-party code; the registry holds both labellings today (about 1,300 windows of that kind on each side).

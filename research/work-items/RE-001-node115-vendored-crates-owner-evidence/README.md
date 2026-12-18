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
| dependency | 3,540 | 4,214,479 |
| first-party | 843 | 890,911 |
| undecided | 2,702 | 3,566,498 |

| Rule | Dependency | Bytes | First-party | Bytes |
| --- | ---: | ---: | ---: | ---: |
| `registered`: a window with this extent is registered | 1,568 | 1,714,151 | 389 | 280,598 |
| `fp-location`: a panic Location in first-party source |  |  | 86 | 234,904 |
| `map-reader`: loads the base map visitor text |  |  | 3 | 1,984 |
| `shape`: same masked instructions as registered windows of one side | 247 | 148,062 | 109 | 65,058 |
| `location-set`: same Location records as registered windows of one side | 1,309 | 1,670,334 | 256 | 308,367 |
| `crate`: only Locations of crates whose registered windows are 98 % dependency | 213 | 459,533 |  |  |
| `each-crate`: Locations of several crates, each of them 98 % dependency in at least 10 registered windows (serde, serde_json, rmp-serde, serde_core and std excluded) | 84 | 129,582 |  |  |
| `neighbour`: pointer-table neighbours or address takers are all dependency | 119 | 92,817 |  |  |

So 843 functions (891 kB) in this allocation are first-party code or first-party generics, and between 3,540 and
6,242 are dependency code. The undecided part is mostly `open` functions with no Location or text (1,846, 1.14 MB),
derived decoders that load a named type text (153, 919 kB), and `serde_json`, `rmp-serde` and `serde_core` functions
whose Location sets occur in registered windows of both sides or in none (592, 1.22 MB).

Snapshot of 2026-12-17 (second run): the parts registered 898 more of these functions since the first run, so the
`registered` rows grew and the other rules decide fewer. `each-crate` was added in this run and decides 84 functions
(129,582 bytes), for example `alloy-trie` with `keccak-asm` and `nybbles`, `h2` with `indexmap`, and `hyper-fork` with `tokio`.

## How far to trust the sides

Each rule was applied to every registered whole-function window of node #115 (118,378 at the snapshot) while that
window was left out. Bodies with the same exact shape do not vote for each other.

| Rule | Right: dependency | Wrong: first-party called dependency | Right: first-party | Wrong: dependency called first-party |
| --- | ---: | ---: | ---: | ---: |
| `fp-location` |  |  | 1,271 | 22 |
| `map-reader` |  |  | 1,523 |  |
| `shape` | 44,667 | 347 | 3,624 | 256 |
| `location-set` | 6,785 | 37 | 472 | 34 |
| `crate` | 1,346 | 8 |  |  |
| `each-crate` | 90 |  |  |  |
| `neighbour` | 7,781 | 102 |  |  |

A dependency verdict is right 98.7 to 100 % of the time, a first-party verdict 93 to 100 %. `each-crate` is checked
in rule order above, so only on the 90 windows that earlier rules leave open. Applied alone to all registered
windows it is right for 2,934 and wrong for 4: first-party functions that inline Tokio, rayon or itoa code
(0x3713300, 0x4784e20, 0x4770c90, 0x4494840). The registered windows are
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
`--write` refreshes them and the hold-out counts in [records.json](records.json); [write.log](write.log) is the
last refresh and the check of `each-crate` applied alone.

## Next

A dependency count for this lane can be recorded only once the 2,702 undecided functions are resolved. The named-type
decoders need the rule that decides whether a derived visitor inlined into a library function is library or
first-party code; the registry holds both labellings today (about 1,300 windows of that kind on each side).

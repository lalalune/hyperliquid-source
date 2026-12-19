# RE-002 / #11391: node #115 codegen-units lower bounds from duplicate panic-Location records

- Component ID: `foundation` (build provenance, build plan field `profile.codegen_units`).
- Target: Linux x86-64 node #115, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `origin/main` `5de5e7f0fb`.
- Claim status: observation (8,475 Location records of #115; four controlled harness
  builds) and a scoped inference (lower bounds on the number of codegen units of four
  first-party crate windows). No byte window, coverage or gate is added. `profile.codegen_units`
  stays unresolved.
- Question (#11391 "Narrow codegen-units ... look also at the order and number of
  duplicate copies per crate"; issue hypothesis: 16 fails if a large #115 crate holds
  more distinct copies of one private helper than 16 units allow).
- Answer: the duplicate-copy test does not falsify 16. The crate that holds the `l1`
  window needs at least **11** objects, the `base` window at least 9, the `node` window
  at least 10, the second `node/` window (`node-bin`) at least 8. No window needs more
  than 16, and these records cannot give an upper bound (see below). Under thin LTO each codegen unit is one
  object, so `codegen-units` is at least 11 for that `l1` crate, which excludes 1, 2, 4
  and 8 there.

## Reproduce

From the repository root, offline, Python 3.12 with pyelftools 0.33 (harness part only):

```sh
p=research/work-items/RE-002-i11391-location-copy-census
python3 -B $p/census.py                       # pinned #115 only; --write refreshes census.json
UNITS="4 8 16 64" OUT=$PWD/work/i11391-dupb \
  bash research/work-items/RE-002-i11391-codegen-units-sweep/cgu_build.sh   # about 1 min per build
python3 -B $p/harness_control.py work/i11391-dupb/4=4 work/i11391-dupb/8=8 \
  work/i11391-dupb/16=16 work/i11391-dupb/64=64  # --write refreshes harness-control.json
python3 -B $p/xref_control.py work/i11391-pairs/base=16   # --write refreshes xref-control.json
python3 -B $p/verify.py                       # census, controls, harness roots if present, manifest
```

`work/i11391-pairs/base` is the 16-unit root built by
`RE-002-i11391-profile-flag-pairs/pair_build.sh` (same settings as `cgu_build.sh` at 16).

The builds are the `RE-002-node115-deps-wave-requests` harness with thin LTO, opt-level 3,
overflow checks and `-C save-temps`, only codegen-units changing. Nothing is executed:
neither #115 nor the harness.

## Method

A Rust panic `Location` is a 24-byte record: pointer to the file name, its length, line,
column. In #115 (PIE) each one sits in `.data.rel.ro` with an `R_X86_64_RELATIVE` pointer
into `.rodata`. `census.py` reads every 8-byte-aligned record in `.data.rel.ro` whose
pointer has such a relocation, whose length is 4..399, whose line and column are
plausible and whose name ends in `.rs`: **8,475 records, 4,379 distinct contents**
(file, line, column).

Two facts turn these records into an object count. Both are checked in the harness
(`harness-control.json`, builds at 4, 8, 16 and 64 units):

1. **No object holds the same content twice.** 73, 109, 149 and 221 post-ThinLTO objects
   (453 to 462 records) contain 0 duplicates. Equal records at different addresses
   therefore come from different objects.
2. **Linked records keep object order.** rustc passes the post-ThinLTO objects to
   rust-lld sorted by file name, `<bin>-<h>.<crate>-<h>.<crate>.<h>-cgu.N.rcgu.o`, so
   by crate (`RE-002-i11391-link-input-order`). In all four builds the records of the
   linked executable (445 to 451) are exactly the name-sorted concatenation of the
   objects' records, with the rest removed by `--gc-sections`. Each object's records are
   contiguous. The reversed object order is rejected (control).

In a run of records from one crate, every two equal records need an object boundary
between them. `min_objects` places the fewest such boundaries (greedy interval stabbing)
and returns a lower bound on the objects in the run. The single largest copy count is a
weaker bound of the same kind.

**Windows.** #115 carries no symbols, so crate ranges come from the sort order. A window
lies between the longest record run of a dependency that sorts just before the crate and
one that sorts just after it. Its core runs from the first to the last record whose file
is in one first-party source directory. Only crates that sort between the two anchors
can lie in the window. Of those, only a crate built from that directory, or one that
depends on it, can hold its source locations. The census records the anchors:

| Window | Lower anchor run | Upper anchor run | Core (`.data.rel.ro`) | Own records | Records |
| --- | --- | --- | --- | ---: | ---: |
| `l1` | k256, 70 records, `0x6461bf0..0x6462268` | log4rs, 9, `0x6494ca8..0x6494d68` | `0x6468aa8..0x6493a00` | 175 | 639 |
| `base` | aurora-engine-modexp, 54, `0x63f7378..0x63f7870` | base64, 9, `0x6403070..0x6403130` | `0x63f8db0..0x6401e28` | 136 | 744 |
| `node` | miniz_oxide, 36, `0x6495c78..0x6495fc0` | parking_lot_core, 10, `0x64bd4f0..0x64bd5c8` | `0x649ba00..0x64bcad0` | 229 | 849 |
| `node-bin` (`node/` sources) | h2, 92, `0x6430b60..0x64313e8` | httparse, 10, `0x6453d10..0x6453de8` | `0x64314e0..0x6451c70` | 228 | 1,273 |

## Results (`census.json`)

| Window | Most-copied content | Copies | Lower bound on objects (`min_objects`) |
| --- | --- | ---: | ---: |
| `l1` | `z_vendor/serde_json/src/read.rs:570:9` | 11 | **11** |
| `base` | `library/std/src/sync/once.rs:219:20` | 8 | 9 |
| `node` | `z_vendor/serde_json/src/ser.rs:2032:9` | 8 | 10 |
| `node-bin` | `z_vendor/serde_json/src/ser.rs:2022:9` | 7 | 8 |

The 11 `l1` copies are at `0x6468e38`, `0x646ec50`, `0x6473c00`, `0x6478240`,
`0x6479d30`, `0x647dd08`, `0x6484240`, `0x6487a18`, `0x648c940`, `0x648f428`, `0x6493818`.
Over the whole image the most-copied content is the same `read.rs:570:9` with 45
records, but those span many crates and bound nothing per crate.

Controls (`verify.py`):
- Raising the line number of the second `l1` copy (in memory) lowers that window's
  count to 10 and changes the census.
- `min_objects` returns the stated value on fixed sequences.
- The recorded harness controls are recomputed from the build roots when present. The
  linked sequence must not fit the reversed object order.

Harness calibration: with 4, 8, 16 and 46 objects (64 requested), the harness crate's
bound is 3, 4, 5 and 5. The bound is far below the real count, because a small crate has
few repeated panic sites. A bound of 11 is therefore a floor, not an estimate.

## Inference and limitations

- **16 is not falsified.** No window needs more than 16 objects. This method gives only
  lower bounds, so it cannot show that the value is 16 rather than 32 or 256.
- **At least 11 for the `l1` crate** (9 for `base`, 10 for `node`). This assumes that
  the sort-order model holds for #115 as it does for the harness link. The windows then
  hold only crates sorting between their anchors, and among those only the `l1` (or
  `base`, `node`) crate holds the core's source locations. Crate names are inferred from
  source paths: #115 has no symbols. `node/` sources also occur in a second window
  between the h2 and http records, apparently another crate (probably the binary). It
  is the `node-bin` window: it needs at least 8 objects. A binary crate named like
  `hl_node` would sort there (after `h2` and `hex`, before `http`); its `node/src/hl_node.rs`
  records (50) fit that, but the crate name is not shown.
- Cross-object references created by ThinLTO promotion do not affect the bound: each
  record is still defined in exactly one object.
- Per-package overrides remain possible. The bounds apply to these four windows only.

## Why these records give no upper bound

An upper bound needs records proven to share one object. Two candidate signals fail:

- **File-name strings.** The 8,475 records use 808 distinct file names and exactly 808
  name pointers (`census.json` `file_names`, `file_name_pointers`): the linker merged the
  per-object copies of each name (`.rodata` is `SHF_MERGE|SHF_STRINGS`), so a pointer does
  not identify an object.
- **Code references.** The rule "a function and the Locations it references lie in one
  object" fails in the harness (`xref-control.json`, 16 units, 149 objects): of 2,117
  relocations from code to a Location, 200 reach a Location of another object, through
  17 of 77 Locations that ThinLTO promoted to globals. Attributing code copies to
  objects through their Location references is therefore not sound.

Result for `profile.codegen_units`: lower bounds only (11 / 9 / 10 / 8 in four windows),
16 not falsified, no upper bound from Location records. Next question: an object-identity
signal that survives linking unmerged and is never shared across objects, or a
dependency rebuilt with the #115 feature set so that its object count can be compared.

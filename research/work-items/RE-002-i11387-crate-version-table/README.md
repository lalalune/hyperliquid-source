# RE-002 #11387: one checkable version table for the 131 z_vendor crates of #115

- Component ID: `RE-002` (public dependency lock, issue #11387, delivery area 3 of #3929).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: origin/main `0d3bec25ac`; the ten crates of `published.json` were added on `619f06ac4e`.
- Claim status: Location positions and per-release token fits are observations.
  A row's version set is an inference from them; `exact` means exact **among the
  tested releases** only. Build features are unrecovered for every row.
- Scope included: all 131 `z_vendor/<directory>` names that #115's panic
  `Location` descriptors carry (2,741 distinct positions, 5,101 descriptors).
- Scope excluded: releases not vendored in this repository, not in the import and
  not in `published.json`, Cargo feature closure, `z_forks/hyper-fork`,
  system libraries, and whole-ELF identity.

## Result

`table.json` is the machine-readable table the issue asks for: one row per
directory with crate, `status` (`exact` / `range` / `unknown`), `versions`,
evidence (position count, descriptor count, SHA-256 of the sorted
(file, line, column) set, one descriptor VA and path VA), the releases tested
here with their agreeing-position counts, the imported fits, the directory
label, refinement exclusions, `features: "unrecovered"`, and a `strength` flag
(`weak` below four positions). `check_lock.py` checks any Cargo.lock against it.

| status | rows | before published.json | prior import (crate-releases.json) |
| --- | ---: | ---: | ---: |
| exact | 101 | 97 | 92 |
| range | 30 | 25 | 29 |
| unknown | 0 | 9 | 10 |

Changes from the import, each from binary evidence:

- **indexmap: none to exact 2.10.0.** The import's cache had no fitting release.
  The repository's `indexmap-2.10.0` fits all 14 positions; 2.7.1 fits 10,
  2.14.2 and 2.15.0 fit 0.
- **serde: 1.0.228-1.0.230 to 1.0.228-1.0.229.** serde_core 1.0.230 misses 3 of
  13 positions (RE-002-i11387-serde-release-bound, pinned), and serde X pins
  serde_core =X.
- **Four labelled directories become exact by their label:** secp256k1-sys-0.10.0,
  sha2-0.9.9, socket2-0.4.10 and socket2-0.5.7. Their positions fit several
  releases; the `z_vendor` name carries the version. socket2-0.5.7 has one
  position, which 0.6.5 also fits here, so its version rests on the label alone.

Replay: 89 vendored release directories for 63 of the 131 crates are scored here
with the token-start rule of `RE-002-node115-data-objects/versions.py`. 42 rows
have a replayed fit. No release the import names as fitting fails here (zero
contradictions), and no two copies of one release score differently. 31 of the
101 exact rows are confirmed by the replay and 4 more by `published.json`; 66 rest on
the import (whose cache is not on this machine) or the label. 35 exact rows have
fewer than four positions and are flagged `weak`.

## The nine unknown rows

`published.py` scores all 696 crates.io releases of the nine crates that had no
fitting release, and of alloy-eips. Each archive has the SHA-256 of its crates.io
index line.

| directory | positions | releases tested | fitting releases | after requirements |
| --- | ---: | ---: | --- | --- |
| alloy-consensus | 33 | 152 | 2.2.0, 2.3.0 | 2.2.0, 2.3.0 |
| alloy-eips | 15 | 152 | 2.1.1 to 2.4.2 (6) | 2.2.0 to 2.4.2 (5) |
| alloy-rlp | 3 | 20 | 0.3.6, 0.3.15, 0.3.16 | 0.3.15, 0.3.16 |
| bzip2-sys | 1 | 15 | 0.1.3 to 0.1.12+1.0.8 (10) | 0.1.3 to 0.1.12+1.0.8 (10) |
| ethabi | 14 | 44 | 17.1.0, 17.2.0, 18.0.0 | 18.0.0 |
| impl-serde | 12 | 11 | 0.4.0, 0.5.0 | 0.4.0 |
| jsonrpsee-core | 12 | 54 | 0.25.0 to 0.26.2 (5) | 0.25.0 to 0.26.2 (5) |
| native-tls | 1 | 25 | 0.2.12 | 0.2.12 |
| openssl-sys | 1 | 185 | 0.7.7 to 0.9.109 (11) | 0.9.109 |
| ruint | 32 | 38 | 1.20.0 | 1.20.0 |

**Tabs.** ethabi, impl-serde and jsonrpsee-core looked modified: their best releases
fit 1 of 14, 6 of 12 and 6 of 12 positions. They are indented with tabs, and rustc 1.95.0 writes
two different columns for such a line. In a body compiled with its own crate a tab
is four columns wide; in a body instantiated from another crate's metadata it is
one. `tab_probe.py` shows both from one source file, at opt-level 0 and 3. #115 has
both for one expression: `.expect(` on line 251 of jsonrpsee-core
`src/server/method_response.rs` is recorded at column 61 (tab one wide) and 70 (tab
four wide). `published.fits_line` accepts either column, and all three crates then
fit unmodified releases. `versions.py` is unchanged, because its import is pinned.

**Requirements.** Where several releases fit, a crate that depends on the row can
refuse some. None of these directories has a versioned sibling in `z_vendor`, so
#115 holds one release of each.

- ethabi: ethers-core 2.0.14 requires `^18.0.0`, as does every ethers-core 2.0
  release. 17.1.0, 17.2.0 and 18.0.0 have the same `src/encoder.rs`.
- impl-serde: primitive-types 0.12.2 requires `^0.4.0`. 0.4.0 and 0.5.0 have the
  same `src/serialize.rs`.
- openssl-sys: openssl 0.10.73 requires `^0.9.109`.
- alloy-eips and alloy-rlp: both fitting alloy-consensus releases require
  alloy-eips of at least their own version (`^2.2.0`, `^2.3.0`) and alloy-rlp
  `^0.3.14`.

**alloy-eips was wrong.** The table gave it as exact 2.1.1, the only fitting release
in the import. 2.2.0 to 2.4.2 fit its 15 positions too, and alloy-consensus refuses
2.1.1. The row is now a range.

**ruint 1.20.0** agrees with the build of `RE-002-node115-ruint-div-link`, which
chose it from three positions. 1.20.1, the build input of
`RE-002-i3929-ruint-modular-division`, misses 6 of 32 positions. That packet does
not claim the release, and its byte comparisons are not affected.

## hl-node lock check

`python3 check_lock.py src/hl-node/Cargo.lock` on lock SHA-256
`ec03b69f3a9fa861f2c3bc5167998262f25faf9cd33d68df111de1baa4484b48`
(raw output in `lock-check-hl-node.log`):

| verdict | rows |
| --- | ---: |
| match | 24 |
| conflict | 8 |
| missing (constrained, not in lock) | 99 |
| unconstrained | 0 |

The eight conflicts are lock pins that #115 rules out among the tested releases;
the replay here tests the locked release directly for all eight:

| directory | positions | table | lock | lock release here |
| --- | ---: | --- | --- | --- |
| bzip2-sys | 1 | 0.1.3 to 0.1.12 | 0.1.13+1.0.8 | fits 0/1 |
| const-hex | 3 | 1.14.0, 1.14.1 | 1.20.0 | fits 0/3 |
| secp256k1 | 4 | 0.31.1 | 0.29.0 | fits 0/4 |
| secp256k1-0.30.0 | 4 | 0.30.0 | 0.29.0 | fits 1/4 |
| secp256k1-sys | 3 | 0.11.0 | 0.10.0 | fits 0/3 |
| smallvec | 10 | 1.13.2 | 1.16.6 | fits 4/10 |
| socket2-0.4.10 | 1 | 0.4.10 | 0.6.5 | fits 0/1 |
| socket2-0.5.7 | 1 | 0.5.7 (label) | 0.6.5 | fits 1/1; label conflict only |

The bzip2-sys position is `lib.rs:74:5`, the `panic!` in `bz_internal_error`. It is
one position in the Rust wrapper: the C sources that the bzip2 packets compare are
bzip2 1.0.8 in every release from 0.1.8+1.0.8 on.

None of the table releases for these eight are vendored in the repository or
present in the box's cargo cache, so the lock cannot be corrected offline.

## Reproduce

From the repository root, Python 3.12.3, with the readers of
`RE-002-node115-data-objects` (its `scan.py`, `partition.py`, `versions.py` are
imported, unmodified):

```sh
p=research/work-items/RE-002-i11387-crate-version-table
python3 -B "$p/verify.py"                       # re-derives table.json, controls
python3 -B "$p/check_lock.py" src/hl-node/Cargo.lock
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/tab_probe.py"                    # needs rustc 1.95.0
```

`published.json` needs the archives, which are not in the repository. Fetch them
into a directory outside it, then replay offline:

```sh
d=~/hl-sources; mkdir -p "$d/index" "$d/crates"
for c in alloy-consensus alloy-eips alloy-rlp bzip2-sys ethabi impl-serde jsonrpsee-core \
    native-tls openssl-sys ruint ethers-core openssl primitive-types; do
  curl -sf -o "$d/index/$c" "https://index.crates.io/${c:0:2}/${c:2:2}/$c"
done
for c in alloy-consensus alloy-eips alloy-rlp bzip2-sys ethabi impl-serde jsonrpsee-core \
    native-tls openssl-sys ruint; do
  python3 -c 'import json,sys;[print(json.loads(x)["vers"]) for x in open(sys.argv[1])]' "$d/index/$c" |
    while read -r v; do
      curl -sf -o "$d/crates/$c-$v.crate" "https://static.crates.io/crates/$c/$c-${v/+/%2B}.crate"
    done
done
python3 -B "$p/published.py" "$d"               # requires published.json byte-identical
```

A release published later adds a row, so the replay then reports drift. Its output
and that of `tab_probe.py` are in `published.log` and `tab_probe.log`.

`verify.py` reads the pinned #115 binary (digest checked), re-decodes every
24-byte `Location` in `.data.rel.ro` under `z_vendor/`, scores the repository's
vendored sources, requires the import's per-directory position counts to equal
the re-derived ones, applies the pinned serde exclusion, validates the table and
requires `table.json` byte-identical (`--write` regenerates it). Inputs and their
pins: `crate-releases.json` `3c6413ba...`, serde `records.json` `b2106c42...`.
Only repository copies are scored, so the result does not depend on a machine's
cargo cache. Output: `offline.log`.

Controls (all rejected): dropped directory, wrong target digest, serde_core
1.0.230 kept, label overridden, unfit release promoted (alloy-consensus 1.7.3),
a release refused by a parent kept (alloy-eips 2.1.1), feature overclaim, a replay-failing release kept (memchr 2.8.3), an
import-failing release kept (keccak-asm 0.1.9), and memchr 2.8.2 scored against
its 9 positions with every column moved one to the right, and
impl-serde 0.4.0 scored the same way under the tab-aware rule. impl-serde 0.4.0 must
also fail the rule without tabs.

## Results and limitations

- A fit is a necessary condition under an unmodified-source-layout assumption,
  not code identity. Releases between tested ones can fit too: keccak-asm is
  `exact 0.1.6` on one position with 0.1.4 and 0.1.9 failing, and 0.1.8 (named
  by RE-002-node115-keccak-version-compare as reproducing the native code) was
  never tested on that position.
- The import lists only fitting releases and up to three failing ones, not its
  full tested set; `imported.failing_sample` keeps those.
- native-tls, openssl-sys and bzip2-sys have one position each and alloy-rlp three.
  ethers-core (one position) and primitive-types (two) are weak rows themselves, so
  the ethabi and impl-serde choices rest on them.
- alloy-rlp 0.3.6 also has tokens at its three positions, but two of them are in a
  test and on an attribute. The requirement excludes it.
- `fits_line` accepts two columns on a tabbed line and is therefore a weaker test
  there. #115 does not record which column a body used.
- `features` is `unrecovered` for all 131 rows. Harness declarations in
  RE-001-i11387-r6w13-crate-version-join are rebuild contexts, not #115 features.
- No lock, build, registry window or progress gate is changed.

Next question: score all published releases of the other range rows the same way,
starting with jsonrpsee-types (its import lacks 0.25.0, 0.25.1 and 0.26.2) and
alloy-primitives, and then correct the hl-node lock rows that conflict.

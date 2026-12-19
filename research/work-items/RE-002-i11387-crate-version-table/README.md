# RE-002 #11387: one checkable version table for the 131 z_vendor crates of #115

- Component ID: `RE-002` (public dependency lock, issue #11387, delivery area 3 of #3929).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: origin/main `0d3bec25ac`.
- Claim status: Location positions and per-release token fits are observations.
  A row's version set is an inference from them; `exact` means exact **among the
  tested releases** only. Build features are unrecovered for every row.
- Scope included: all 131 `z_vendor/<directory>` names that #115's panic
  `Location` descriptors carry (2,741 distinct positions, 5,101 descriptors).
- Scope excluded: releases not vendored in this repository and not in the import
  (fetching them needs approval), Cargo feature closure, `z_forks/hyper-fork`,
  system libraries, and whole-ELF identity.

## Result

`table.json` is the machine-readable table the issue asks for: one row per
directory with crate, `status` (`exact` / `range` / `unknown`), `versions`,
evidence (position count, descriptor count, SHA-256 of the sorted
(file, line, column) set, one descriptor VA and path VA), the releases tested
here with their agreeing-position counts, the imported fits, the directory
label, refinement exclusions, `features: "unrecovered"`, and a `strength` flag
(`weak` below four positions). `check_lock.py` checks any Cargo.lock against it.

| status | rows | prior import (crate-releases.json) |
| --- | ---: | ---: |
| exact | 97 | 92 |
| range | 25 | 29 |
| unknown | 9 | 10 |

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
with the token-start rule of `RE-002-node115-data-objects/versions.py`. 41 rows
have a replayed fit. No release the import names as fitting fails here (zero
contradictions), and no two copies of one release score differently. 29 of the
97 exact rows are confirmed by the replay; 68 rest on the import (whose cache is
not on this machine) or the label. 33 exact rows have fewer than four positions
and are flagged `weak`.

Unknown (no tested release fits all positions): alloy-consensus (33 positions;
repository 2.1.1 fits 22), ruint (32; 1.21.1 fits 16), ethabi (14; untested
here), impl-serde (12; repository 0.4.0 fits 6), jsonrpsee-core (12), alloy-rlp
(3; 0.3.17 fits 0), bzip2-sys, native-tls and openssl-sys (1 each).

## hl-node lock check

`python3 check_lock.py src/hl-node/Cargo.lock` on lock SHA-256
`3b692c8aeabab0bd37f7e17f93a6caedb9c2da040f0bf0a7e01b2f857e48b572`
(raw output in `lock-check-hl-node.log`; identical output for the later lock
`733cd4482241a1ea610f669a65c28cc2968921d0ea8fe917d4ae6c51463b097a`):

| verdict | rows |
| --- | ---: |
| match | 23 |
| conflict | 7 |
| missing (constrained, not in lock) | 92 |
| unconstrained | 9 |

The seven conflicts are lock pins that #115 rules out among the tested releases;
the replay here tests the locked release directly for all seven:

| directory | positions | table | lock | lock release here |
| --- | ---: | --- | --- | --- |
| const-hex | 3 | 1.14.0, 1.14.1 | 1.20.0 | fits 0/3 |
| secp256k1 | 4 | 0.31.1 | 0.29.0 | fits 0/4 |
| secp256k1-0.30.0 | 4 | 0.30.0 | 0.29.0 | fits 1/4 |
| secp256k1-sys | 3 | 0.11.0 | 0.10.0 | fits 0/3 |
| smallvec | 10 | 1.13.2 | 1.16.6 | fits 4/10 |
| socket2-0.4.10 | 1 | 0.4.10 | 0.6.5 | fits 0/1 |
| socket2-0.5.7 | 1 | 0.5.7 (label) | 0.6.5 | fits 1/1; label conflict only |

None of the table releases for these seven are vendored in the repository or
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
```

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
feature overclaim, a replay-failing release kept (memchr 2.8.3), an
import-failing release kept (keccak-asm 0.1.9), and memchr 2.8.2 scored against
its 9 positions with every column moved one to the right.

## Results and limitations

- A fit is a necessary condition under an unmodified-source-layout assumption,
  not code identity. Releases between tested ones can fit too: keccak-asm is
  `exact 0.1.6` on one position with 0.1.4 and 0.1.9 failing, and 0.1.8 (named
  by RE-002-node115-keccak-version-compare as reproducing the native code) was
  never tested on that position.
- The import lists only fitting releases and up to three failing ones, not its
  full tested set; `imported.failing_sample` keeps those.
- `features` is `unrecovered` for all 131 rows. Harness declarations in
  RE-001-i11387-r6w13-crate-version-join are rebuild contexts, not #115 features.
- No lock, build, registry window or progress gate is changed.

Next question: fetch (with approval) the releases adjacent to the 25 range rows
and the 9 unknown rows, plus const-hex 1.14.x, secp256k1 0.30.0/0.31.1,
secp256k1-sys 0.11.0, smallvec 1.13.2 and socket2 0.4.10/0.5.7, rerun
`verify.py`, and pin the hl-node lock rows that conflict.

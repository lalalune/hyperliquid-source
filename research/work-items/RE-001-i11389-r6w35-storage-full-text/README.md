# RE-001 / #11389 / #3929: storage retained-body full-text rematch

**Result: zero new function windows at refreshed origin/main. Full harness rebuild blocked offline.**
This is a negative static research result, not a completed harness census or an implementation increment.
Component allocation: storage; compared code is dependency/sysroot code, with no first-party ownership claim.
Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question and inputs

Does widening the retained compiler bodies from
`RE-009-i3910-storage-residual-rebuilds` beyond its 31 selected storage FDEs
produce previously uncompared functions anywhere in `.text`?
The packet retains seven source records representing six distinct compiler bodies.
Source byte and census hashes are recorded in `measurements.json`; original
MIT harness source and compiled-body provenance remain in that existing packet.
No original target bytes are transplanted into a build and no captured executable runs.

The clean checkout was branched once from `9228a69fadf2d3badc918016d2f1c26ffce01662`.
A second fetch reviewed `64564708bab3fe3c5bb8cc6cc329f8e61086ec6f` without switching,
merging, or changing the prior branch. `latest-main.json` records that review.

## Observations

All 135,313 distinct complete `.text` FDE ranges were available to the scan;
only 1,403 pairs had a retained source body of the same extent.
There is no lower-half address cutoff, symbol-owner filter or drop-glue filter.
This is full-address coverage for six retained templates, **not all functions
emitted by the harness** and not a complete function inventory.

| Pair outcome at the branch baseline | Count |
| --- | ---: |
| Non-relocation byte mismatch | 1,159 |
| Linker-relaxation mismatch | 112 |
| Masked-equal small body with unbound/wrong callee | 97 |
| Accepted comparison overlapping registry | 33 |
| Accepted comparison already in another packet | 1 |
| Initially unregistered source comparison | 1 |

The initially unregistered comparison is VA `0x16a22c0..0x16a22d7`, a 23-byte
formatting thunk: 19 raw-equal bytes, four masked GOTPCREL bytes at offset 19.
Its tail jump resolves through GOT `0x64df720` to `Formatter::pad` at `0x167fa70`.
The source is the retained `<&T as Display>::fmt` instantiation. Machine code
and the callee support that comparison; they do not uniquely prove its generic
Rust type. The earlier action-signer packet already described the target callee.

**The refreshed main already registers it as `node115-xcopy-16a22c0`, with
`RE-001-node115-exact-copy-registration/strict.json` record 709. No new credit.**
The other initially unregistered registry extent, `0x5162610..0x5162782`
(370 bytes), already has the identical source-body hash in
`RE-001-node115-upper-twins-6/comparison.json`, record 70. It is also excluded
from new credit. Its helper/data closure is not established here.

## Controls and normalization

Comparison uses the existing `byte_progress.compare` and the original compiler
relocation records. Exact body lengths are required. PC-relative relocation
fields and only recognized linker relaxations may differ. Small bodies additionally
require each relocation's resolved code destination to carry the matching
registered symbol; labels ignore legacy Rust hash suffixes as in the original census.

The 97 rejected small candidates and six representative binding failures are
recorded. All 19 unmasked single-byte mutations of the 23-byte thunk fail;
a truncated body fails; changing only the masked GOT displacement still passes
the byte comparison but fails the destination-binding gate. The rediscovered
370-byte body rejects all 322 unmasked single-byte mutations. These are in-memory
comparator controls, not executable target modifications.

## Reproduce and checks

From repository root, with both recorded Git revisions available:

```sh
python3 -B research/work-items/RE-001-i11389-r6w35-storage-full-text/replay.py
```

The default replay validates the target digest, retained source digest, exact
FDEs, comparisons, mutations, baseline registry/packet overlap and the refreshed
main overlap check. Baseline registry and changed evidence are read from pinned
Git revisions; no checkout changes are made. Original unchanged packet files
and repository Python helpers are required. Python 3.12.3; rustc 1.95.0
(59807616e, 2026-04-14); Cargo 1.95.0 (f2d3ce0bd, 2026-03-21); GNU objdump 2.42.
Exact check commands and concise logs are in `checks.txt` and `offline.log`.
`make doctor` and initial/final `make verify` passed. Coordinator owns the full
suite and catalogue checks. No inventory/literal interpretation was changed,
so `make reproduce` was not run.

## Blocking unknown and limits

Both attempted builds used `--release --offline --locked -j2`, with
`CARGO_BUILD_JOBS=2`, `RUSTFLAGS='-C save-temps'`, and separate `work/` target dirs.
The residual harness fails resolving `mio` (lock requires 1.2.6; repository
source found at 1.2.5). Only 21 of its 30 registry package versions were found
under repository `src/`. A second existing rocksdb harness fails resolving
`rocksdb` from the offline index. Neither failure was bypassed, no dependencies
were downloaded, and no lockfiles or source manifests were changed.
Consequently no fresh build or all-emitted-functions claim is made. The replay
uses previously retained compiler output; it does not independently reproduce
that compilation. Unknown callees, data, vtables, missing-FDE functions and
whole-ELF equivalence remain outside this bounded result. No registry or gate
changes are requested. Next step: supply the exact locked offline dependencies,
then scan every emitted object function rather than just the six retained bodies.

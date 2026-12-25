# RE-009 #3910 · Original checkpoint reference checks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source snapshot `e5492762d03394abe0da53b41bcb0d5a1c51d4f6`.
The active two-selector checkpoint comparison needs the earlier linked
load and save observations. Calling `load-reference/check.py:baseline()`
on this snapshot stops at the source hash before reaching those comparisons.
This packet runs the original scripts with their original checks intact in
a temporary view. It leaves all source packets and registrations untouched.

## Reproduce

Run from the repository root with Python 3.10+ and NumPy. Measured offline
on Darwin arm64 with Python 3.12.14 and NumPy 2.4.4. The captures are read
as data. Neither a compiler nor Git history is required for replay.

```sh
set -eu
p=research/work-items/RE-009-i3910-oldcheck45
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
shasum -a 256 -c "$p/INPUTS.sha256"
d=$(mktemp -d)
trap 'rm -f "$d/blocked.log" "$d/replay.log" && rmdir "$d"' EXIT
python3 -B "$p/replay.py" --blocked > "$d/blocked.log"
cmp "$p/blocked.log" "$d/blocked.log"
python3 -B "$p/replay.py" > "$d/replay.log"
cmp "$p/replay.log" "$d/replay.log"
```

An isolated packet can instead pass `--root /path/to/checkout` to each
invocation. The script authenticates the 135 files in `INPUTS.sha256`,
copies only these inputs to a temporary directory and links the three
large read-only data files (the ELF and two native-library registries).
Each command starts a separate Python interpreter there. It never invokes
capture, save, table generation or build modes. The temporary view expires
when the script exits.

## Three independent reasons for the failures

1. `RE-009-i3910-storage-reference-check/verify.py` originally came from
   `1ca21f0eccce022144729ac5131f27d77f0bd06e`. Updates
   `9193e3b4d1794cfd4d8673cea9f4e83745ebe3a4` and
   `4ee512d6292150b3f2a1b293ff5e9270dc141985` added selection across
   later links. This changed its digest from `3f7bc06d…` to `46e549f2…`.
   The exact source of `check`, `summary`, `controls`, `labels`, `storage`
   and `table` is unchanged. The complete `refs.py` digest still matches.
2. The retained `RE-009-i3910-storage-integration/baseline/{records.json,differences.tsv}`
   pair equals the two files at `1ca21f0ecc`. Load, save and scan check
   their hashes, then read `verify.TABLE` at the live path. The old table
   has 361 rows and the current one has 276. The original/current counts
   by caller family are 74/23 for load, 20/10 for save and 16/16 for scan.
   Only scan retains the same address, field and class triples. Restoring
   the verifier alone leaves load blocked on `reference differences`.
3. `hub-reference/replay.py:path_ids()` also binds the original
   `RE-009-node115-db-hub-ownership/Cargo.lock` from
   `49acd243113ddb392c4ab63d8865e3b167b8204f`. The shlex update in
   `cdc638f715abe2378369fee274786954228f2b12` changed `e9a24621…` to
   `e0be51aa…`. The lock and verifier are the two differing entries in
   the hub comparison's 35 inputs. The restored lock is used only for the
   original comparison digest. The active build keeps its updated lock.

`forward.patch` is the exact zero-context diff from those original files
to the current versions, including the one changed summary in the verifier's
`offline.log`. The script checks every reverse hunk, requires the three
original SHA-256 values in `OLD`, and regenerates the complete forward diff
byte for byte. It places the existing frozen pair at the original paths.
The unmodified checks still pin the classifier, earlier placements and
compiled evidence. Direct runs against the live paths retain their original
failures, recorded as exit status and terminal diagnostic in `blocked.log`.

## Comparison and limits

The current audit passes on 139 windows and 3,157 fields. The original
audit passes on 97 windows and 2,555 fields. Both refuse all 11 damaged
records. These are overlapping populations. Load, save, save-followup,
scan, marker, four checked-reference scripts and three hub commands pass.
The 12 failed invocations recur on the current files. Controls also reject
three incomplete restorations and a one-byte edit each to `refs.py` and
the frozen records.

`replay.log` retains full static stdout. `CASES` pins the inclusive ranges
of the original packet logs. Load matches saved link A (lines 26–33 and
35–37), including each raw code comparison, CFI, LSDA and field classes.
Link B's raw equality counts differ. The static check reads one ELF in
the allocator comparison and reports saved observations at exit. The
original build log checked two ELFs and reported a fresh build. The
additional hub `--archives` mode compares the first nine result lines
twice, verifies both comparison digests against the capture logs, reports
its own 18-capture check and reproduces the two recorded output digests.
All other static outputs match the indicated contiguous ranges exactly.

Load still reports 58 resolved, 16 remaining and two regressed fields.
Save retains two differences. The earlier hub comparison retains five.
These are results for their respective historical links. This replay
adds zero registered bytes and changes no classifier, mask, identity
claim or acceptance gate. It covers archived static checks only.

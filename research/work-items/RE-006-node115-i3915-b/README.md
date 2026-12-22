# RE-006 #3915 — multi-market fee selection at the three perp match steps

Does each maker and taker call recover the intended market through a colliding
index, and which debit reaches the capacity calculation?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed lalalune/hyperliquid-source #3915 from the supplied issue snapshot
against main `bf0aa906413e5f939677e90712503e713629347f`. Valid, partially stale.
The whole-match-call packet already exercises perp execution. Neither windows
nor extent_mismatches in byte-coverage.json lists any of the three step starts.
The seed catalogue is empty. Orderbook remains 3/4. No live issue query.

## Reproduce from root

```sh
set -eo pipefail
p=research/work-items/RE-006-node115-i3915-b
python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU objdump/readelf
2.42 for inspection. Replay invokes
`rustc +1.95.0 --edition=2021 -O "$p/model.rs" -o work/i3915-b-model`
(59807616e). Uses work/index/node-115-fde.tsv and the pinned ELF.
`make doctor` completed, Ghidra unavailable. `make verify` passed artifact
signatures and imports then failed on the existing tools/elf_index.py packet
digest. No shared changes. Static interpretation only.

## Observations

offline.log records both engine xrefs per step and both role calls per step.
The FDE ranges used for focused Capstone decoding are 5911dd0..591273f,
5912740..59130af and 23f5460..23f64bc (hex, end exclusive). Each call uses
R_X86_64_RELATIVE slot 0x64e5b18 to 0x4487fa0. Replay begins at the role
stores listed in paths, seeds the preceding user copy and live registers,
checks 47 argument bytes at entry and stops at the next caller instruction.
The asset moves from rsp+0x18 (central +0x20) to argument +8. The role
at +0x2d becomes quote +0x3c. Side input is fixed at 1 before maker inversion.

With +0x378 zero and +0x408 = 2^63+1 the four-row case takes 0x448812d
to 0x3ed2910. The latter reads the table at +0x3c0, compares 16 control
bytes per group and loads index i from ctrl - 8*(bucket+1). At 0x3ed2993
it checks the full key at rows + 48*i + 40. A mismatch continues through
candidate lanes. A group with deleted lanes but no empty advances by 16
on the first retry. At 0x4488160 the chosen row supplies f64 +0 and byte +8.
0x4488080 calls 0x3c15ba0. We compare presence, active scale bits, reduction
and role, then unsigned output +0x60 and returned XMM0 bits. Inactive scale
payload is ignored because tag 3 bypasses it.

96 agreements = six sites × two index layouts × eight cases (four tag
values for key 10003, three other hits and a miss). The log prints one
representative per role and case. The first fixture placed key 10001 in
bucket 16 behind an empty first group. Retained as a negative control, it
returns the miss debit 200000 instead of 400000. Index equal to length
reaches 0x3ed29f1 with (4,4) in both layouts, stopping before panic.
Changing JNE to JE at 0x3ed2998 in interpreter memory selects a colliding
row and changes all six results.

## Interpretation and limits

RE-010-node115-exchange-perp-match-fees supplied the fixture, interpreter
hooks and single-market result. RE-004-i3913-volume-writer-scale-table
established this table for a different consumer. New here is the joined
caller-to-quote replay through the real multi-entry probe including wrap,
deleted lanes, second group, wrong-key and bounds controls. This supports
the logical map and (1,1) fallback in src/exchange/src/perp_match_fees.rs
for reachable rows. The independent Rust model projects positive default
rates on 1e9 with tag 0 reduction and tag 3 disabled. No builder or referral.

The hash call at 0x47172c0 is stubbed with a synthetic placement value
after checking the asset. Control lanes are synthetic. No table construction,
hashing, live account lookup, arbitrary rate rounding, post-return risk
decision, settlement, unwind or engine-wide equivalence is claimed.
Engine calls are static xrefs. The caller prefix and the exchange crate
are outside this replay. No registerable body, candidate rows or gate change.

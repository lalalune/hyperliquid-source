# RE-006 #3915 · Last live TWAP order and outer account removal

Orderbook, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1c8e43483a071ebc22e22ed94248559750abbbec. MIT. Static only.

## Evidence

account-tree established the outer collectors. account-root and
account-leaf covered occupied secondary entries. This comparison
follows the separate live outer BTreeMap::remove through both branches
of remove_kv_tracking to remove_leaf_kv. Addresses are ELF VAs.

| take +0x2b8 calls | prune +0x3c calls | search +0x10b calls | tracking +0x123 and +0x26d call |
|---|---|---|---|
| 0x4ddfdc0 from 0x5a10560 | 0x51d8f30 | 0x4d32f50 | 0x4d21e20 |
| 0x4dddf70 from 0x5a10250 | 0x51d8a70 | 0x4d345e0 | 0x4d2a110 |

Each search loads memcmp via GLOB_DAT 0x64dfb50. At +0x82
ba140000004c89ff41ffd4 passes length 20 and calls r12. After
tracking returns, 49ff4e10 decrements the length at tree +16
before 807c240f01 checks the root change flag. The leaves contain
c60001 at +0xb2d. Both prune callers reload length at outer +24
and test below 32 immediately after the call. Thus a successful
32 to 31 transition can demote the live index during that removal.
The new host fixture drains median accounts from 31, 32, 33 and
256 users sharing 19 prefix bytes. It checks surviving payloads,
repeat misses, order, representation and retention until the last
order. Seven tests pass. No target execution or branch coverage claim.

## Implementation and comparison

Two clean four-unit ThinLTO builds of the parent secondary.rs and
priority-range mymap.rs give the following per path.

| Complete FDE body | Raw equal | Placed equal | Fields |
|---|---:|---:|---:|
| search and removal | 557/601 | 601/601 | 11 |
| tracking | 775/783 | 783/783 | 2 |
| leaf | 2918/3046 | 3046/3046 | 32 |

Total 8500/8860 raw, 8860/8860 placed. No masks. PC32, PLT32
and GOTPCREL use destination minus four minus field VA. Each
individual byte flip and each destination shift by eight breaks
equality. comparison.json retains target and source hex, deltas,
calls, FDE bounds, dynamic slots, literals and source locations.
Search and leaf CIEs, placed FDEs and LSDAs agree. Tracking unwind
identity remains unchecked. The same Live layout explains both
paths. Actual type names and joint final link remain unresolved.
The catalogue covers these ranges via dependency representatives.
No duplicate registration or gate requested. Next compare the live
cleanup targets 0x4c2cfe0, 0x4c2c7f0 and 0x51b9ea0.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32,
rustc 1.95.0. Exact flags in comparison.json. cursor.build checks
the two source digests. Use --write to regenerate the comparison.
Only the reconstructed host tests execute. No Cargo or network.

~~~sh
set -eo pipefail
d=research/work-items/RE-006-i3915-twap-secondary
export PYTHONPATH=work/elf3915:$d/ring-call-closure:$d/removal-unwind:$d/demotion-thin:$d/cursor-layout:$d/account-tree:$d/account-ring:$d/account-root:$d/account-leaf:$d/account-balance:$d/account-cleanup:$d/cursor-panic
u=$d/live-tree
python3 -Bu "$u/live.py"
t=$(mktemp -d work/repair3915.XXXX)
cp research/work-items/RE-006-node115-priority-range/crate/mymap.rs "$t"
cat "$d/secondary.rs" "$d/account-tree/accounts.rs" "$u/live.rs" >"$t/tests.rs"
rustc +1.95.0 --edition 2024 --test "$t/tests.rs" -o "$t/tests"
"$t/tests" --test-threads=1
(cd "$u" && sha256sum -c MANIFEST.sha256)
~~~

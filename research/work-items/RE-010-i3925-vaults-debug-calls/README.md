# RE-010 #3925 | Calls below UserState and Ownership Debug

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference bf7b68e049. Static analysis only. Can the same typed
UserState and Ownership build account for the downstream float and
calendar calls, including their unwind records?

## Reproduce

From the checkout root, Linux x86-64, rustc and cargo 1.95.0, LLVM
22.1.2, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. Use fresh
work/v28 for the two build scripts. The first supplies the locked
offline chrono dependency. The second builds the MIT fields.rs probe
twice with release optimization, overflow checks, ThinLTO, two CGUs
and saved objects. No execution of the target or probes.

```sh
set -eu
d=research/work-items/RE-010-i3925-vaults-tracker-entry
q=research/work-items/RE-010-i3925-vaults-debug-tables
p=research/work-items/RE-010-i3925-vaults-debug-calls
for f in "$p" "$q" "$d"; do (cd "$f" && sha256sum -c MANIFEST.sha256); done
bash "$d/build.sh"
bash "$q/build.sh"
python3 "$q/check.py" >work/v28/tables.log
cmp "$q/offline.log" work/v28/tables.log
python3 "$p/check.py" >work/v28/calls.log
cmp "$p/offline.log" work/v28/calls.log
python3 -m pytest -q tests/test_vaults_i3925_debug_literals_115.py
```

## Evidence

All addresses are ELF VAs. records.json gives the ten operand VAs,
GOT slots, exclusive extents, symbol identities, field types and
addends, source and placed hashes, raw comparison and frame bytes.
Resolve the three direct float references of 0x1688450 and seven
GOT references of 0x1628bc0 and 0x162a760 from the previous packet's
predictions. Check every displacement against the ELF. The GOT paths
follow R_X86_64_RELATIVE addends into .text. The two chrono callers
share core::fmt::write, and the second calls one Display method three
times. Count each destination once.

| Destination | Role | Object raw / size | Fields | FDE bytes |
|---|---|---:|---:|---:|
|0x167bc20|decimal exact|979 / 1049|18|48|
|0x167c040|decimal shortest|748 / 798|13|40|
|0x167c360|exponential shortest|877 / 967|23|44|
|0x1680500|fmt::write|448 / 448|0|52|
|0x1680cbf|panic_bounds_check|49 / 61|3|28|
|0x1688a20|unsigned Display|243 / 251|2|36|
|0x1688c00|signed Display|268 / 276|2|40|

## Implementation and comparison

The saved core objects supply all seven STT_FUNCs. Both builds agree
on every record. Only the 61 emitted four-byte relocations are masked
for the initial comparison, 3612/3850 bytes raw. Replay S + A - P
in the zero fields using existing RE-002 std-float-link,
std-assert-link and sysroot-shared-bindings-link evidence. These
bindings are reused assumptions. The write body has no relocations.
All 3850 placed bytes match. Each full body has one .text hit.
The linked symbol and target FDE agree in extent. Rebase only the
CIE distance and initial PC. All seven CIEs and FDEs match with no
LSDA. Reject shifted starts, first-byte flips, each corrupted field
even when still masked-equal, and changed final frame bytes.

Apply the previous typed predictions to the five remaining fields of
each registered Debug candidate. Require equality to the full earlier
typed placement and to the target. UserState at 0x44dbab0..0x44dbb55
goes from 145 to 165 raw bytes, Ownership at 0x44e5c60..0x44e5d3d
from 201 to 221. The earlier table packet checks the alternative f64
vtable and both complete frames. Use --write to regenerate records.json,
--register for vaults_registry_i3925 and then make catalogue.

## Limits and registration blocker

The in-memory registration preview passed the original output, manifest,
binding and wrong-literal tests. test_registry_entries failed at line
62 of test_vaults_i3925_debug_literals_115.py because the old test
required the partial candidate to remain active. The narrow fix checks
the placed source against the full target and the prior candidate
against the same unchanged delta. No original evidence is rewritten.

The seven helpers are already rust-core windows. No duplicate
registration, new first-party interval or gate. The chrono callers
retain their two extra four-byte FDE padding runs in the source
build. Decimal conversion and padding calls below these seven
helpers and the full component denominator remain outside this
comparison. Next trace the shortest-decimal conversion call below
0x167c040 to its digit generator and compare the unwind edge.

## Companion replay for the relationship comparison

In the six-writer packet, promotion preserves the full p12 objects
under prior_candidate. The p12 source search still classified
0x28bb8a0, 0x44a8150 and 0x4d800c0 as externally occupied because
the active source changed. Its 16-CGU VaultRelationship search took
one compiled candidate and returned zero of three. The shared encoder
search now recognizes a placement's preserved source only when the id,
interval, target and evidence agree. This changes no recorded output.
The bounded search now finds exactly three and reproduces each stored
symbol, source hash and type list. No claim on other build variants.
After the relationship-pair build, replay from the repository root.

```sh
python3 research/work-items/RE-010-i3925-vaults-debug-calls/search.py work/pair1
```

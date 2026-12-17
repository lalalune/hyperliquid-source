RE-001-node115-placed-source-census
===================================

Read-only census for the open placed-operand policy decision on #3929. It changes no registry entry and no gate.
Target: node #115 (a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301), .text windows of the
byte-window registry at main c87f79faa7 (registry digest and catalogue digest in offline.log).

Question: how much of the registered and raw-equal .text depends on source bodies whose relocation fields were
filled by placement (placed.bin, placed.hex) or by a link against node-derived addresses (linked-code.bin, linked.bin,
linked.hex, linked-text.bin)? What would remain if each such window fell back to the newest unplaced body in its
prior_candidate chain?

Method (census.py)
- method = placed / linked / unplaced, from the source file name only (regex PLACED_FILES).
- fallback = first prior_candidate (pointer entries resolved) whose source is unplaced. It is verified when its body
  digest matches the recorded body_sha256 and its extent equals the window. Raw-equal bytes are then recounted
  against the #115 .text bytes.
- current raw-equal bytes come from research/catalogue/byte-coverage.json at the same commit.

Observations (offline.log, census.json)

| scope | placed+linked windows | bytes | raw-equal now | no unplaced fallback | raw-equal after fallback |
|---|---:|---:|---:|---:|---:|
| all | 76,740 | 28,988,997 | 28,801,512 | 7,180 / 1,142,349 B | 25,664,549 |
| first-party | 6,018 | 2,505,998 | 2,456,007 | 780 / 173,531 B | 2,118,967 |
| dependency | 70,722 | 26,482,999 | 26,345,505 | 6,400 / 968,818 B | 23,545,582 |

Unplaced windows: 23,887 / 15,298,818 B (first-party 5,597,908 B). The registry holds 100,627 node115 windows / 44,287,815 B (summed per window; 19 are not yet in the catalogue snapshot, which lists 100,608).
Raw-equal bytes that depend on placement: 3,136,963 (first-party 337,040). 1,137,614 of them lie in windows that have
no unplaced fallback. Those windows would have to be unregistered or given a new built source.
Per-component rows are in offline.log (summary.py). The first-party components with the most windows that lack a
fallback: abci 383 (32,358 B), node-runtime 207 (47,592 B), transport 89 (23,963 B), evm 62 (17,993 B).

Inferences and limits
- The name classifier is a proxy. 85 unplaced-named windows have a source_kind that mentions plac/link. Most are
  wording ("unplaced ET_REL", "placeholder", "linked into a bin"), but about 12 ("ELF-based placement",
  "placed Rust sysroot source build") are placements under other file names. They are listed in census.json.
  Unplaced-named hex bodies that were hand-written with node operands are not detected.
- "linked" mixes two cases: real GNU ld / rustc links whose external symbols are put at #115 addresses, and bodies
  patched from decoded #115 destinations. This census does not separate them. That is the policy question itself.
- Fallback raw-equal counts equal bytes only. It does not recheck relocation qualification of the fallback body.
- The commit a89245b31d (S3 zero-peeking waves, 3 new placed.bin) is not referenced by any registry window, so its
  "+30,362 B raw-equal" title moves no catalogue number. It is not counted here.

Reproduce: bash research/work-items/RE-001-node115-placed-source-census/run.sh

## Rerun after the Wave 12 / 12B integration (2026-12-17 ~13:10Z)

census.json and offline.log now describe current main. census-107a7718e2.json and offline-107a7718e2.log keep the first run. delta.py prints the change per scope (offline.log, last block).

Observations
- Placed plus linked windows: +1,554 windows, +2,022,683 B, +1,928,802 raw-equal B. First-party: +1,852 windows / +2,098,021 B. Dependency: -298 windows / -75,338 B.
- Largest first-party increases: action-wire +562 (541,658 B), abci +613 (418,174 B), staking +99 (484,962 B), evm +45 (385,531 B), info-api +162, consensus +102.
- Windows with no unplaced fallback: +53 (+51,866 B): node-runtime 31, bridge 13, orderbook 4, transport 3, risk 2.

Inferences and limits
- The delta is net. It also contains PR 11254 (e2aeede031, placed credit withdrawn from dependency windows) and other lanes' changes since c87f79faa7. It does not isolate one commit.
- The abci, action-wire, staking, consensus and evm increases match the packets that 2f18821a6e and 77e483f311 wired into the registry (RE-009 abci wave2, RE-010 action-wire wave1, RE-009 staking wave2, RE-008 consensus wave3, RE-011 evm wave1). That is an inference from the per-component sizes; this packet does not read git history.
- Whether this credit stands is the open placed-operand decision on #3929. Nothing is retired here.

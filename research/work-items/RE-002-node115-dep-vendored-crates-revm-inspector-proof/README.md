# RE-002 #3929 · revm-inspector on node #115

Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Packet prepared on fe3cb2e3e6458ea72f1e93535bfaa52a2fd1c5cd.
Only this directory changes. No acceptance or implementation byte credit.

## Provenance

RE-002-node115-vendor-inventory/inventory.json lists handler.rs and traits.rs.
RE-002-build-provenance/provenance-115.json leaves the directory version null.
Both agree with the unversioned z_vendor paths here. Neither establishes a fork.
RE-002-node115-revm-alloy-wave18-census/harness/Cargo.lock supplies the
public comparator revm-inspector 41.0.0, archive SHA-256
`2e470b2a5e177918944d8cd26174455b61b8fbfbbe7fe411d28b4097e410d11e`,
VCS 6effb301cd836dcaf4848b7ebdb71093c6067bef, crates/inspector.
Its MIT LICENSE accompanies the verbatim handler.rs lines 276–298 in
inspect_log.rs. All five distinct file/line/column tokens agree, including
traits.rs 121:56 at the precompile log slice and handler.rs 296:51 at unwrap.
No uniqueness across releases is established. The node lock, local edits,
features, concrete inspector types and optimization settings remain unknown.

## Native observations and interpretation

The verifier reads actual pcrel sdata4 FDE starts and ranges for the indexed
sites and decodes from entry to end. Ten R_X86_64_RELATIVE filename records
with checked lengths receive twelve ordinary RIP-relative LEAs in seven
FDEs. This scan excludes other reference forms. See offline.log for each VA.

* 0x22d9070 and 0x433e7a0 contain byte fetch, indirect step and successful
  fallthrough to an unsigned wrapping add 0x60 / compare 5. Exactly A0–A4
  branch to the two log call blocks, consistent with handler.rs 252–254.
  0x22d92ac calls through 0x64e4e48 to 0x5adf700. 0x4340b4b calls through
  0x64ea6e8 to 0x4328f00. This links both copies to opcode dispatch.
* Each 428-byte body returns early for byte values 1–55 at interpreter
  offset 0x110. Otherwise zero at context +0x280 takes the 296:51
  failure edge to 0x1680c10. The nonzero path loads a base at +0x278,
  multiplies count by 80 and reads backwards from the end. This supports
  last-log selection. Mapping the early return to is_return is inferred.
  No callback side effects are established. Calls via [rax] and [rax+32]
  remain dynamic. memcpy resolves only to an import.
* Target versus target gives 400/428 raw equality. Only nine four-byte
  displacements differ, seven GOT calls, one direct call and one LEA.
  The LEA resolves to distinct records with equal path and coordinates.
  The verifier checks every destination and all remaining bytes. No source
  equivalence follows. Neither body nor 0x22d94a0 overlapped a windows
  entry in research/catalogue/byte-coverage.json on the preparation base.
* Three calls reach 0x22d94a0 (341 bytes). The two mismatch paths pair
  Call and Create format prefixes with 206:17 and 212:17 respectively.
  On the Call path input tag 1 passes. A nonzero byte at RSI+32 skips
  the clock path. Otherwise 0x22d950d reaches a clock_gettime import via
  0x5c842e0 and the routine later stores a flag at offset 32. This suggests
  a concrete timing hook beyond generic frame_end dispatch. Attribution
  to a particular private callback or vendor modification is unresolved.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on initial checkout
19f8801cc3b7e7a1003c35c68c6a5b4f43b4651e. Packet replay below uses
Python 3.12.3, pyelftools 0.32, Capstone 5.0.7 and rustc 1.95.0.
Requires the existing work/index/node-115-fde.tsv. From repository root

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-revm-inspector-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
```

For additional archive validation, stage the locked public build input once
and run the same offline comparison used for the retained log.

```sh
curl -fsSL https://static.crates.io/crates/revm-inspector/revm-inspector-41.0.0.crate -o work/insp.crate
python3 "$p/verify.py" work/insp.crate >work/inspector-check.log
diff -u "$p/offline.log" work/inspector-check.log
```

Proof of change: both corrupted in-memory CMP bounds lose LOG4 and are
rejected after independent redecoding. The licensed function compiled
against logical doubles selects the last entry, panics on active empty
logs and skips return actions across nine cases. No target or full revm
build was executed. The doubles do not validate native layouts.

Runtime logs: offline.log records the archive check, ELF edges, raw differing
instructions, corruption controls and Rust output. No UI, hardware or
performance changes.

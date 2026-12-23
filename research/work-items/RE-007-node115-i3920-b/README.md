# RE-007 #3920 · Hip3DeployerFee growth mode through three #115 RMP readers

Component `dex-registry`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed main `bf0aa906413e5f939677e90712503e713629347f`. Independent MIT Rust
probe with repository-vendored dependencies under their respective licenses.

## Question and issue status

Do the two differing calls at +605 and +3671 in the middle fee reader
implement the same growth-mode choice as its siblings? The supplied
lalalune/hyperliquid-source #3920 acceptance task is still valid on this tree.
The count of 476 is stale (docs/PROGRESS.md lists 649 windows, 701,112
compared bytes). research/progress.json still has identity false and
total_function_windows null. This is an offline assessment of the supplied
issue against main. The checkout provides no independent live issue metadata.

[Batch 9](../RE-007-node115-dex-registry-identity-batch-9/harness/l/src/dex.rs)
already models the field. [Its callee review](../RE-007-node115-dex-registry-batch9-callees/README.md)
left type arguments unresolved from helper sizes and immediate sets.
The new evidence connects the actual field selection, two output layouts,
singleton-map path and both name matchers across all three copies.
The catalogue's VoteChoice label on the 452-byte visitors and AccountMode
on the string leaves describe shared code shapes. Neither alone identifies
what is being decoded here. The seed catalogue has no inferred entries.

## Observations

All coordinates are ELF VAs. Replay checks exact indexed .text FDE extents
and instruction boundaries, direct calls and selected branches, with no masks.
[offline.log](offline.log) gives each chain in fee, enum, singleton visitor,
any_inner, bytes, string order. Call sites are fee map and sequence, enum
direct and singleton, singleton to any_inner, then the three leaf calls.

* In 0x31f61b0 the word 0x6d67 at 0x31f6714 selects 2 minus equality,
  hence 1 for gm. The branch through 0x31f68ba reaches the selector and
  r14b == 3 guard. Both duplicate and absent arms reference gm at 0x79362a.
  0x31f640d and 0x31f7007 pass stack output in RDI and reader in RSI to
  0x2f36ce0. Both test byte 0 for 9 and use byte 1 as the mode.
  Non-9 goes to 0x31f72dd or 0x31f70d4. The map path stages success,
  f64 and mode at rsp+0xa8/0xb0/0xb8, sequence at +0x40/48/50.
  Both copy to result offsets 0/8/16 through 0x31f70c7. Three is a
  missing-field sentinel here, outside the three observed mode outputs.
* The 580-byte enum uses rsp+0x18 for its direct helper return, versus
  +8 in the 537-byte pair. All dispatch success to words 9, 0x109,
  0x209. Cached fixmap kind 0x80 with count 1 clears the marker to 1
  at reader+0x20 and calls the singleton visitor. That visitor calls
  the same any_inner with edx=1 as the direct arm. Its three success
  stores require the following marker 0xc0. EOF goes to tag 0.
* In 0x33b7e40 the relative table maps 0xa0 to 0x33b809a and 0xc4 to
  0x33b80ce. Bin8 reaches the bytes call at 0x33b8261 with dl nonzero.
  The string route tests the indirect validation result, using bytes at
  0x33b82eb or string at 0x33b8316. Replay recovers names and output
  words independently from byte guards and overlapping dword or qword
  comparisons. Every pair gives enabled=0, disabled=1, blocked=2.

## Inference and limits

The fee context and lowercase names support GrowthMode for these six
calls, including the outlier. No global type attribution follows. The
probe tests the inferred wire contract with fs=0.5 and gm first in maps
or second in sequences, direct and singleton names, fixstr and bin8.
Rejected cases change one bit per name position or omit/replace nil.
These are Rust results against static expectations. No captured bytes
were executed. The checks do not exhaust the CFG, prove the indirect
UTF-8 helper, compare formatting, drops or unwind arms, or cover other
markers and foundation rows. No compiled-body comparison or new
registerable window, registry edit or acceptance change.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools
0.32, rustc 1.95.0 (59807616e), Cargo 1.95.0 (f2d3ce0bd), serde
1.0.229, rmp-serde 1.3.0. make doctor passed. make verify passed
artifact and import checks then failed on the existing tools/elf_index.py
packet digest mismatch. Full checks centralized. From repository root
with work/index/node-115-fde.tsv present, run

```sh
p=research/work-items/RE-007-node115-i3920-b
python3 "$p/replay.py" >work/i3920-b.log && diff -u "$p/offline.log" work/i3920-b.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: replay builds only the local probe with cargo +1.95.0
build --offline --locked -j2 --target-dir work/i3920b --manifest-path
"$p/Cargo.toml". It checks 24 call sites across 18 FDEs and compares
136 Rust results (24 successes and 112 rejections), zero mismatches.

Runtime logs: [offline.log](offline.log) includes successful wire inputs
and four detected scratch mutations affecting rel32, result displacement,
disabled tag and blocked spelling. The artifact remains unchanged.

# RE-009 #3923 daily archive results on short checkpoint scans

Which member names reach the maintenance caller when tar, publication and
marking have different outcomes, and in which order are duplicates marked?

Reviewed main 45bdeafe4ff102700e1fd6186ba8396f6b380345. Linux x86-64
artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The ownership snapshot in research/questions lists lalalune/hyperliquid-source
#3923 open. The supplied acceptance checklist remains valid on this base.
The ABCI inventory records engine_tar_daily_evm_checkpoints, and the
catalogue credits the maintenance dispatcher and core insertion helper.
The intervening archive body still has no corresponding complete comparison.
The seed catalogue has no inferred seeds. No live issue query was made.

## Contribution and overlap

[Intersection](../RE-001-node115-evm-archive-checkpoint-intersection/README.md)
starts with supplied order. [Command](../RE-009-node115-daily-archive-tar-command/README.md)
stops at argv. [Completion](../RE-009-node115-evm-archive-completion/README.md)
starts after preparation. The existing engine also has a marker pass and a
dispatcher generic over Archive. This packet connects short unsorted rows and
exact directory names to that result boundary, using the actual node115-abci
entry type, command builder, completion planner and marker pass. It adds
ordered result propagation across command failure, skipped work, publication
failure and duplicate marker failures. No new credit for individual helpers.

## Observations

ELF VAs, exclusive FDE ends from work/index/node-115-fde.tsv.
The call at 0x4d98cab in [0x4d98c40,0x4d98f80) resolves via RELATIVE
0x64e9540 to [0x38c40f0,0x38c51ee). The caller checks overflow of zero
minus the first word at 0x4d98cb3. Success moves three words at 0x4d98df6
and drops 24-byte elements at 0x4d98e40 before the follow-up.

* 0x38c431d bypasses sorting below two rows. 0x38c4ed0 switches to
  [0x64e9260] at 21. Otherwise 0x38c4ee8 calls [0x4373cf0,0x4373da2)
  with prefix length one. The 32-byte row insertion compares +24 against
  the prior height with unsigned jae at 0x4373d4f and shifts further only
  on jb at 0x4373d99. The replay interprets loads, stores, comparisons and
  branches on opaque three-word identities plus u64 heights.
* 0x38c4361 filters before 0x38c438a/4393 read the selected endpoints.
  Zero count and an already regular final file write (0,8,0) at
  0x38c4739 and 0x38c4606. 0x38c4819 projects selected names. The
  24-byte result is saved at rsp+0xb0 through +0xc7.
* The command error edge at 0x38c4a3e stores the error and high-bit
  sentinel at 0x38c4a51..0x38c4a62. Success reaches preparation at
  0x38c4cbc. A nonzero preparation result is dropped before rechecking
  the final path at 0x38c4cdf. Cleanup, promotion and absent stage
  converge at 0x38c4d68 even on ordinary errors. The pointer loop at
  0x38c4d80 steps by eight, then 0x38c4dab..0x38c4dc7 transfers the
  saved projection to the caller, including its original length.

## Inference and limits

The Rust interface infers Result<Vec<String>, E>. Success carries attempted
members even if no regular output remains. Equal heights retain distinct
directory identities in scan order on this short path. LargeSortRequired
is a local scope stop before filtering. No native rejection at 21 is implied.
The harness uses generated scratch files and a command observer. It never
runs tar, a shell command from the target, or captured code. Both scans,
path generation, actual process status decoding, allocator failures, logging,
unwinding and large sorting remain outside this result. The comparison
interprets the short sort, evaluates selected owner branches with injected
outcomes and checks return stores statically. Membership and projection use
the prior packet's semantics. This is partial behavior evidence only.
No registerable byte window, authenticated replay, root or gate claim.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32,
rustc 1.95.0 (59807616e), cargo 1.95.0 (f2d3ce0bd). Repository root replay
uses the packet lock and two build jobs. See [offline output](offline.log).

```sh
set -e
p=research/work-items/RE-009-node115-i3923-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" > work/i3923-a.log
diff -u "$p/offline.log" work/i3923-a.log
```

Proof of change: 12 traces including the local scope stop, malformed names,
0 and u64::MAX, equal heights, existing final, final appearing in preparation,
directory lookalike, missing stage and command error. Preparation, publication,
cleanup and marker callbacks deliberately return errors whenever invoked.
Height corruption changes the interpreted order. Removing the returned names
or swapping tied markers fails the trace comparison.

Initial checkout bf0aa906413e5f939677e90712503e713629347f passed
`make doctor`. `make verify` verified pinned binary and imports then failed
on the pre-existing tools/elf_index.py packet digest. The bridge advanced
main before implementation. No ABCI source drift between those revisions.
Full repository checks and catalogue integration deferred to coordinator.

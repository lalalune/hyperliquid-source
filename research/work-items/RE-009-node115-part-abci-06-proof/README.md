# RE-009 #3923 ABCI digest recheck key-set lifetime

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Non-UI source change in src/node115-digest-vote-admission/tracker.rs.
Test base f0b1f97c848b4c29f4d41b7ff1fe7a1d97b87b38 plus the source
hash in offline.log. Only independent Rust ran. All ELF observations are static.

## Reproduce from the repository root

```sh
p=research/work-items/RE-009-node115-part-abci-06-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh"
```

make doctor and make verify passed on the test base with the source edit.
The first check.sh invocation exceeded a 90 second shell limit during release
compilation. The complete rerun passed 19 default, 19 release and 17
no-default-feature tests and Clippy. offline.log records tool versions,
inputs, original instruction bytes, eight readelf FDE ranges, CFG checks,
four rejected in-memory byte changes after digest validation and Rust output.

## Proof of change

The earlier RE-017-node115-digest-vote-admission/recheck-rows pass checks
which candidate wins. Its generic callback takes both sets. Feeding that
callback into RecheckContext::apply eagerly projected the short map even
on weight refusal. The new producer uses the same ordered scan with a
borrowed Support. It drops the long set before constructing the short set.
The public callback still receives both sets. lib.rs admission, support.rs
storage and history.rs post-vote inspection remain independent of this scan.

ELF VAs are exclusive at the upper bound. 0x5afa3d4 calls
0x5373e40..0x5374b63. All five syntactic paths from 0x53741ce to
0x53742bb call 0x53485b0, 0x36c7f70 and 0x5246b60 in order.
The middle routine has a call to 0x422e0f0. EAX survives in R14D
across the last call with R13 passed again. TEST R14B followed by JE
returns zero results to the candidate iterator at 0x5374130.
Only fallthrough prepares the +32 map. All five paths from 0x53742c1
to 0x53743c3 call 0x5349140 before UCOMISD against zero. JNE and JP
route unequal and unordered values away from the signed-zero shortcut.
The path counts include both outcomes of each local branch under normal
call returns. No claim that all paths are feasible for one representation.

The key widths, weighted comparison and temporary disposal interpretation
use RE-017-node115-digest-producer-stake-gate, RE-017-node115-digest-producer-count-gate
and the prior recheck evidence. The Rust adapter uses the existing
digest-support-gate zero fraction shortcut with an empty short set to
obtain just the staking-weight-comparison result, then count_gate with
the actual fraction after success. This keeps downstream dependency locks
unchanged. Pending retention still uses digest-reference-handoff.

## Offline controls and limits

bash "$p/probe.sh" on c162a4ab1ecaa092dd566348d236dfde4fc0c585
with this packet produced before.log (exit 101). initial.log preserves
an earlier invalid clock fixture failure, corrected to Clock(20,1,0).
The single-thread probe counts host allocation requests inside apply
for 0, 64 flat and 65 tree short keys. With weight 2 of 3 and fraction
0.5 the counts changed from 2/10/10 to 2/2/2. With 3 of 4 and no
eligible short keys the count refusal still costs 2/10/10. Negative
zero also exercises selection, where cloning affects allocation counts.
These are differential witnesses for this debug build only. The CFG
establishes the order at zero independently. Selection results are unchanged.

No allocator ABI, exceptional exits, runtime reachability, whole-function
identity, normalization masks, new registered bytes or gate claimed.
0x5afa3b0 already has a catalogue entry. The producer and the separate
0x2376960 history collector remain unmatched. The earlier linked-history
792 versus 834 byte result stands. Next compare the producer's two
set constructors including their distinct projection call targets.

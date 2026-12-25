# RE-008 #3928 Nested epoch iterator unwind dispatch

Staking on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 72a04fbfcbaa00b5b6997bb78cc21f7b168631c2. MIT offline replay.

## Evidence

Change types: non-ui

Proof of change: delegation-snapshot resolved three consuming iterators.
Its code comparison left unwind identity open. The same two-CGU Rust
now selects three exception tables via object relocations. Each row
below has 938/938 placed code bytes, 80/80 placed FDE bytes and 20/20
raw LSDA bytes. All addresses are ELF VAs.

| inferred role | target caller | iterator | FDE | LSDA |
|---|---|---|---|---|
| history | 0x3932f61 | 0x3906900 | 0x122421c | 0x2d31c0 |
| validator | 0x3934ce8 | 0x3909890 | 0x122462c | 0x2d32c4 |
| delegation | 0x452bec6 | 0x3905690 | 0x122408c | 0x2d315c |

Test results: the first unwrap call at +915 ends exactly at the end
of the protected interval [908,921). Return PC minus one selects +936,
the final ud2. The call at +930 selects [921,938) with no landing pad.
Both use 0x64df830 resolving to 0x1680c10. This is static dispatch
metadata only. Reachability and observed panic behavior remain unknown.

## Reproduce

From root on Linux x86-64 with rustc 1.95.0, Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and GNU ar:

~~~bash
p=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$p/signer-error-dispatch/prepare.sh"
python3 -B "$p/epoch-cleanup-placement/check.py" >work/i3928/ep3928
cmp "$p/epoch-cleanup-placement/offline.log" work/i3928/ep3928
d=$p/nested-iterator-unwind
python3 -B "$d/check.py" >work/i3928/itu3928
cmp "$d/offline.log" work/i3928/itu3928
sha256sum -c "$d/MANIFEST.sha256"
~~~

Runtime logs: offline.log retains flags, hashes, calls and records from
two identical replays, including the writer-history-unwind log digest.
Only synthetic Rust tests run in preparation. No captured execution.

## Implementation and limits

Rebuild the pinned ty and writer inputs. Assign each emitted dying_next by
unique full code equality across all three placements using the prior
S-4-P plan. Verify the shared CIE, backward CIE distance, PC-relative
function and LSDA fields. No masks. The three LSDA payloads are identical.
All six cross-placements fail FDE equality. Truncation and bit flips at
every unwind byte also fail. No added window or gate. The two-CGU result
remains separate from the 16-CGU writer. Next resolve the validator tree
drop loop's 1049 versus 1065 byte extent mismatch.

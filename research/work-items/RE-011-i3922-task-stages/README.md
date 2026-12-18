# RE-011 #3922 · Task destruction after eth_call and eth_estimateGas

Component evm-rpc. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on 9da5207ed8 and sibling RE-011-i3922-unstarted-call. MIT.
Question: do the worker, join-result reader and interest-drop paths share
the same task cleanup, and what differentiates the two simulations?

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
Capstone 5.0.7, binutils 2.42 and rustc 1.95.0 (59807616e). Static only.

```sh
set -e
p=research/work-items/RE-011-i3922-task-stages
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/stages.py" >work/stages.log
cmp "$p/offline.log" work/stages.log
for a in 2a97740 2a98dc0 2ac9380 2a940a0; do
  objdump -d -Mintel --start-address=0x$a --stop-address=$((0x$a+216)) artifacts/node/115/hl-node
done
```

stages.py builds only objects. It copies RE-011-i3922-simulation-jobs/harness.rs
(SHA-256 9fb8b71d019c7734d1ccc7e0846e684aad0a0f868a47e904ab29988a70b76fd3)
as jobs.rs, appending estimate.rs for --cfg estimate. No Cargo dependencies.
See offline.log for the base rustc command. Both modes also build with
--cfg extra. The estimate probe additionally tries inline threshold 400.
--write regenerates records.json and tasks.bin. --register upserts the
three new disjoint task windows through the registry. No execution or link.

## Evidence

ELF VAs, exclusive ends. RE-011-i3922-simulation-jobs already binds both
handler polls to their task allocations. This packet checks the relocated
entries at offsets 0, 24 and 32 of 0x6449ab0 and 0x644a1e0. records.json
preserves all direct calls for the indicated caller/callee pairs, the FDE
and LSDA coordinates, raw exception bytes, hashes and individual fields.

| Path | Executor | Result reader | Interest drop | Cell | Stage |
| --- | --- | --- | --- | --- | --- |
| eth_call | 0x2b215d0 | 0x2b14fd0 | 0x2b1a8a0 | 0x2a98dc0 | 0x2a97740 |
| eth_estimateGas | 0x2b29f80 | 0x2b15a80 | 0x2b1ad20 | 0x2a940a0 | 0x2ac9380 |

Each cell drops an optional counted reference at +0x20, calls the
corresponding stage on +0x40, dispatches through the optional waker
table at +0x2a0 (slot +0x18, data +0x2a8), then releases the reference
at +0x2b0. An unwind path calls the shared trailer on +0x290.
The cell twins have different stage targets in both normal and unwind calls.

Both stage-0 paths compare the 16 bytes at +0x10 against (2,0) at 0x452990.
Unequal takes the work tail jump to 0x2a93550 or 0x2ac5c70. Stage 1 differs.
At 0x2a97750 the call path compares a qword with 0x8000000000000003.
Inequality selects 0x2aa7cc0. At 0x2ac9390 the estimate path reads a byte.
0x25 skips cleanup and the values below it select 0x2ab9db0. The remaining
modeled value 0x26 and the call path's exact niche select the boxed branch.
A null +0x20 skips it. Otherwise the +0x28 table supplies an optional
destructor, size and alignment. Nonzero size drives the sized free through
0x64df4a0, including on unwind. The other outer stage skips both paths.

## Comparison and limits

| FDE range | Raw | Equal outside fields | Fields | LSDA rows |
| --- | ---: | ---: | ---: | ---: |
| 0x2a97740..0x2a97818 | 193/216 | 192 | 6 | 2 |
| 0x2a98dc0..0x2a98e91 | 170/209 | 169 | 10 | 8 |
| 0x2ac9380..0x2ac9456 | 190/214 | 190 | 6 | 2 |
| 0x2a940a0..0x2a94171 | 173/209 | 169 | 10 | 8 |

Two builds agree. Three new relocation-qualified dependency windows, zero
raw-equal bodies, 553/639 raw bytes and 551/551 outside the four-byte
PC32, PLT32 and GOTPCREL fields. Three unique compiler bodies (639 B).
Across all four comparisons there are 726/848 raw bytes. The cells share one offset in tasks.bin. The estimate cell already has a foundation comparison
(node115-i3929-hse-2a940a0) and receives no new window. The shared 111-byte trailer
at 0x2ab8fe0 and 216-byte work at 0x2a93550 are witnesses only.
CFA, landing pads and 136 raw LSDA bytes agree across the four comparisons.
A short FDE, opcode flip, omitted field and redirected work call fail.
Adding a variant changes offsets 18 or 22 and 27 in the stages. Adding
a link changes six offsets in each cell without changing either length.

The task structure is a layout hypothesis informed by Tokio 1.53.1
runtime/task/core.rs. The enum model uses the Inner tag shape from
RE-005-node115-error-drop-glue. Opaque nested payloads, scheduler hook,
request and account drop boundaries and allocator imports model codegen.
No claim about type names, exact compiler settings, arbitrary cancellation
timing or transitive behavior. The output bodies measure 340/1036 and
316/388 here. The latter has separate RE-001-node115-i11355-info-error-copies
evidence. The estimate work body is 216/480 or 489/480 with more inlining.
At threshold 400 the map control pointer spills while #115 reloads +0x1e0.
Next compare the hash table cleanup at 0x2a03780 in that context. Full
helper, vtable, data, placement and component identity remain open.

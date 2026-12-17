# RE-010 #3914 · Raw approval through decoded agent writes

Component l1-shared. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0ef4c7c8e91b0256a488343ea27140a2789c494d.

## Reproduce

From the repository root run
`bash research/work-items/RE-001-node115-agent-erase-source/raw-approval/replay.sh`.
Compare stdout to offline.log. This chains the approval-write replay
(including static instruction interpretation on synthetic memory, offline
Cargo checks and the earlier controls). See work/raw-history.log and
work/approval-history.log for intermediate output. No node execution.

## Evidence and implementation

Previously the Rust writer required a resolved name, account check and
deadline. src/node115-agent-erase-state/approval.rs now feeds those
writers from the raw optional UTF-8 string and proposed key after caller
resolution. See offline.log for linked VA bytes, FDE extents, slots,
source and input digests and versions. 0x2c05f77 calls 0x2cf0c40.
The length branch at 0x2cf0d40 rejects more than 100 bytes before the
parser call at 0x2cf0dfb. Two week additions for absent or empty input
saturate separately. Plain nonempty text keeps whitespace and gets
90 days. Slot 0x64e7fa0 resolves to 0x44b7020. The final whitespace-bound
forever marker takes precedence over an embedded delimiter. Otherwise a
misplaced forever marker fails. The until suffix accepts decimal u64
milliseconds including leading plus, then the calendar conversion through
0x64e96c0 can separately fail. At 0x2cf0fae the result enters 0x2c75620.
The proposed nonzero key's account hit precedes the time and pending tests.

## Results and limits

check.py compares each indexed RE-010-node115-agent-approval/cases.jsonl
writer entry or rejection with the optimized probe. It checks rejected
state against a fresh decode. Removal has no deadline argument. Labels
are UTF-8 hex. Four changed inputs diverge. For writes.jsonl it reuses
the prior harness's wire states and allowances, discards resolved labels
and dates and checks full decoded post-state, status and limit. All 407
entry decisions and 167 writes agree. Historical outputs are unchanged
on disk. The two existing live source digests were refreshed after replay.

Account hits and allowance remain external inputs. No claims for leap
clocks, allocation, logging, vaults, physical layout, compiled identity,
normalization, registration or gates. Next derive the chain and child
volume inputs to the named writer.

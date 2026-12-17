# RE-011 #3918 dispatch captured HyperEVM reads

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference aa76dacef493efced1af9241b7cb7f30b18daa97.
Independent Rust in src/evm/src/precompiles.rs.

## Reproduce

From repo root at this revision with the logged tools, cached locked
dependencies and Python Capstone for earlier controls

```sh
q=research/work-items/RE-011-i3918-precompile-routing/read-context-dispatch
bash "$q/replay.sh" >work/dispatch.log && diff -u "$q/offline.log" work/dispatch.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log copy the packet to the reference checkout and capture
both streams of bash "$q/check.sh". The reference required decoded
disabled keys and a supplied block number. It lacks the snapshot API.

## Evidence

Change types: non-ui
Test results: 89919 new cases, 105409 previous spot comparisons and 38 EVM tests per debug and release profile.
Proof of change: dispatch_snapshot_read now walks the selected disabled-set path and feeds the same context to spot and L1 height callbacks. Before compilation failed at the missing API. Both profiles now pass.
Runtime logs: before.log and offline.log include input hashes, compiler results and full ELF VA disassembly of three FDEs. No captured execution.

### Observations

0x38be398 follows context+0x38 to the set. Null root skips height.
The u16 at node+0xe6 limits the scan of keys at +8. Slot 0x64dfb50
is memcmp with length 20. Equality goes to 0x38be438 and writes the
same error fields as 0x38e3b70. Otherwise height underflow selects
the callback, or 0x38be42b follows child +0xe8+8*edge. 0x38be477
calls entry+24 with context in RSI. The table starts at ELF VA
0x646e4e0, file offset 0x646c4e0. Entries 9 and 10 resolve via
0x646e618 and 0x646e638 to 0x38e35f0 and 0x38e3b40.
The former calls 0x3c11570 via 0x64e4e90. The latter follows
context+0x30 then +0x28 after the first gas check, swaps the qword,
and compares against 2056+33*n at 0x38e3c3b.

### Interpretation and limits

The oracle uses all 21 keys directly from the hashed table. It checks
every suffix on empty capture, each high prefix bit, 19 external
handoffs, every input length through 2001 at five gas limits with
valid and missing block state, and all twelve child positions for
each key. Synthetic path fragments include unreadable siblings,
missing children, internal hits, truncated leaf counts and count 12.
Enabled spot uses direct and encoded inputs at both sides of 3112
gas and paired median 27 from the spot-paired-price packet.

Unavailable distinguishes adapter failures from a provider miss.
Only visited fields are checked. Synthetic sparse trees test access
order without assuming full container validity. Other callbacks
remain external. No native ABI ownership, allocator, compiled match,
normalization, registration or gate claimed. Next follow 0x0807
through its provider context and compare its admission to 0x0808.

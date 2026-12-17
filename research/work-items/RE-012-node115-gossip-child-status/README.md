# RE-012 — Which child status changes reach the gossip log and RPC?

Component `node-runtime`. Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree at `043140db1f03cf49f10d462436a5f385ad28abb3` plus local changes.
Addresses are hexadecimal linked VAs. End addresses are exclusive.

## Evidence

Change types: non-ui

Proof of change: [child.rs](../../../src/node-runtime/src/gossip_rpc/child.rs)
implements the hourly status task and typed peer snapshots.
[The RPC server](../../../src/node-runtime/src/gossip_rpc.rs) shares the map
with the task. [RootNodeIp](../../../src/node-runtime/src/gossip_config/file.rs)
supplies the externally tagged IP. [L1Map](../../../src/node115-base/src/l1_map.rs)
reports the remaining length used at 504582c, including both spans of a
wrapped deque. [Tests](../../../src/node-runtime/tests/gossip_child_status.rs)
cover pending wakes, simultaneous replacement during clock sampling, leap
day rollover, snapshot independence and decoding the complete reply.

Test results and runtime logs: [validation.txt](validation.txt), including
offline binary comparisons, controls, focused tests and outstanding
repository failures. [Raw cases](cases.tsv) give the complete synthetic
inputs, storage variants, decision, response bytes and line bytes.
No captured software was executed. No public traffic, chain state or keys.

## Observations

* The [status report census](../RE-001-node115-gossip-peer-status-report/)
  and [RPC dispatch](../RE-012-node115-gossip-rpc-dispatch/) lead to the
  two tasks in 5a62220. At 5a62307 the initial allocation has two counts
  of one, a zero lock word, and an empty ring descriptor (0,8,0,0).
  The owner in r14 is copied at 5a62534 and 5a625d8. The writer in r15
  follows at 5a6253c and 5a625e0. The first task starts with these two
  handles. The second has them at offsets 8 and 10.
* 5a6238c selects the ten bytes gossip_rpc. 5a70f30 supplies an empty
  first string and this second slice to the template at 449faf, then
  calls 1546700 and 1546000 for the daily and hourly writers. 5a625a2
  and 5a6264e both call 15d6730. The tables at 64b8580 and 64b8500
  identify the 0xd0 byte status future and the 0xa50 byte request worker.
  The poll targets are 5a61e40 and 5a5e290 respectively.
* The status poll sets the absent cache word to 8000000000000001,
  distinct from the tree sentinel 8000000000000000. It stores 30.0 as
  a double at 5a620fc and calls 5a2f550. Through 5a2f760 the argument
  becomes 30 seconds and zero nanoseconds for 5cf2150 with the location
  base/src/lu.rs:75:5. A pending poll of 5cf2d30 stores resume tag 3.
  The entry guard refers to node/src/gossip_rpc.rs:62:54.
* On completion, 5a61f08 calls 4fac310. The Peers handler at 5a5dbe9
  uses the same helper on its second handle. The helper acquires a
  shared lock and clones a tree via 5213860 or ring storage via 58571d0
  and 4fcedd0. It releases that lock at 4fac3ff. The cached comparison
  4e06b40 tests length, then 4e56dc0 compares ordered keys and the count
  and flag of each value. Changing just the storage representation does
  not generate a line. The initial empty snapshot does.
* 5a61fd4 acquires the writer. 4e3f760 reads UTC and selects the
  stream. 50e7c90 supplies the compact timestamp and child_peers status
  label, calls 50457f0 for a sequence of pairs, then writes LF and
  hands the buffer to 14c37f0. The tag at 93a200 is Ip. 5a2ff40
  delegates dotted decimal to 50a2ad0. At 4fac950 the verified key
  takes byte +8 and connection_count takes qword +0. The writer lock
  is released at 5a62013 before the normal cache replacement.
* Peers has input tag 1 and internal result tag 4. The encoder 5aaa810
  emits discriminant 1 and visits the same fields on both routes,
  5200490 for a tree and 58272e0 with 5aaa630 for a ring. This ties
  the transport's legacy field names is_validator and value to the
  verified flag and connection count for this response. No validator
  role follows from this flag.

## Implementation and comparison

[child.py](child.py) interprets the selected #115 instructions against
synthetic memory. It models uncontended lock primitives and intercepts
the timer, allocator, copies, clock, decimal timestamp formatting, string
appends, buffer growth, destructive cleanup and final I/O at declared
boundaries. The two polls per case use fresh synthetic task storage,
with the last published cache injected before the ready poll.
[compare.py](compare.py) checks 324 transitions, 12,536 fresh entries,
289 publications and 35 suppressions. Cases include wrapped queues,
one- and two-level trees, all three field differences, leap seconds,
and the integer cutovers through u64::MAX. The independent [Rust client](driver.rs)
uses one continuous cache, feeds the keys in reverse, writes the actual
hourly file and returns every wire body. Both builds agreed on 815,216
file bytes and 126,950 wire bytes. Of 23 single-site changes, two
escaped the modeled path (a step bound and an indirect call). The rest
changed the result or violated a checked invariant.

[records.json](records.json) records FDE digests, constructor blocks,
pointer and call targets, visited bodies and the mutations. [The probe](probe.rs)
keeps both serializer formats and the MessagePack route live with the
visor payload. The release builds use checked arithmetic, unwind and
ThinLTO. [Rebuilt bytes](rebuilt.hex) are whole FUNC bodies. The verifier
checks each displacement and every one-bit byte perturbation. Only
four-byte PC32, PLT32 and GOTPCREL fields with addend -4 are normalized.

| FDE | Probe codegen units | Bytes | Field bytes | Credit |
| --- | ---: | ---: | ---: | --- |
| 5135900 BTreeMap iterator | 3 | 548 | 16 | New rust-alloc dependency |
| 50a2ad0 compact IPv4 | 4 | 382 | 32 | New serde_core dependency |
| 4fac950 peer status | 4 | 281 | 28 | Previously registered first party |

All 1,135 non-relocation bytes agree in both builds. The compact caller
selects the IPv4 specialization by its object relocation. Source location
paths for tree navigation agree by suffix, line and column. No function
in this table is raw equal. The 930 new bytes exclude the existing
status window. Differences remain in the IP wrapper (368 vs 365 bytes),
the length and iterator comparisons (475 vs 407 and 1,683 vs 1,651)
and the outer sequence. The packet retains those source candidates.
It claims no matched denominator for the module, linked identity, full
scheduler equivalence, contended path, I/O failure or progress gate.
The executor supplies the relative wait. The home, draw and clock are
injected. A follow-up question is which live writes change each row
before the two readers see it.

## Reproduce

From the repository root with Rust 1.95.0, the pinned offline allocator
cache from [the ownership probe](../RE-012-node115-gossip-error-ownership/)
or its previously built release directory in DEPS_DIR, and separate build
directories. The runtime build uses a fresh Cargo home.

```sh
p=research/work-items/RE-012-node115-gossip-child-status
d=work/runtime-gossip-115
for n in 66 67
do
    CARGO_BUILD_JOBS=2 TMPDIR=/dev/shm bash "$p/build.sh" "$d/build$n"
done
python3 -B "$p/verify.py" "$d"/build{66,67}
```

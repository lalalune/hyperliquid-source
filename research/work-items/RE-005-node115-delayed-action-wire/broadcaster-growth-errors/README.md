# RE-005 #3912 action-wire broadcaster growth failures

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base f7889387f6ba2450e0b0960db0bc94aef647f160. Independent MIT Rust.

## Evidence

Change types: non-ui

Proof of change: the earlier nested-error test stops at whole field calls.
For array binary case 0 with six bytes free the target keeps the map,
Evm key and c4 before failure. With seven free it also keeps 20. The
former atomic Evm operation could express neither prefix. BroadcasterWrite
now uses try_write in append, with failure boundaries also available to
the borrowed caller. The caller supplies the sink and its error value.

Runtime logs: from repository root run
`bash research/work-items/RE-005-node115-delayed-action-wire/broadcaster-growth-errors/test.sh`.
target.log records ELF VAs, FDE hashes, helper bytes and static traces.
The offline model follows 0x2755c23 to 0x282f570 then 0x22ec540.
It limits simulated spare capacity at that call and returns a synthetic
allocation failure from 0x231dc90. The marker failures at 0x25e783c,
0x25e8ad9 and 0x25e7f6c produce tag zero. Length and payload failures
at 0x25e8854, 0x25e8a4c, 0x25e7e16 and 0x25e82ab produce one.
The outer high bit and 0x2600000003 error word survive each return.

Test results: tests.log records tools, source hashes and debug/release
replay of all 374 insufficient capacities and six exact fits covering
map/array, Evm binary/hex and Address. A marker-as-data mutation fails.
No captured execution or allocator implementation claim. Only complete
chunk sinks model these prefixes. Formatting allocation, oversized inputs,
native layout and compiled equality remain outside this result. The binary
writer and header are already registered dependencies. No new window or
gate requested. Next check variable-length raw transaction data.

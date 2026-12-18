# RE-001 #3929 | Which values survive a suspended gossip RPC?

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static study against 2160c30d7d. All addresses are linked VAs, ends exclusive.
[Raw records](records.json) include object and node text, fields, unwind
comparisons, alternate builds, callers and equal-size search results.

## Evidence

Seven incoming edges from five FDEs lead to [0x5a5ae00,0x5a5b013).
The [task study](../RE-001-node115-connection-task-drops/) connects two
scheduler tables to poll 0x5a60a50. Its Location records include
node/src/gossip_rpc.rs at 107:38 and 130:80, plus net_utils TCP read
and write. Poll passes +0xc00 to 0x5a41860, which advances by 0x70
before calling this destructor. Four length arguments are 0x568, the
size of the compiled future. Using +0xc70 as the live work base
predicts four state reads and six call arguments in poll.

| Item | Work offset | Poll offset | Target or use |
|---|---|---|---|
| State | 0x1a8 | 0xe18 | 0, 3 or 4, otherwise return |
| Send buffer flag | 0x1a9 | 0xe19 | set at 0x5a61915, cleared at 0x5a6170d |
| Reader state | 0x429 | 0x1099 | 3 enables inner dispatch at +0x228 |
| Header or write | 0x230 | 0xea0 | 0x5a47120 or 0x5a59590 |
| Body deadline | 0x268 | 0xed8 | 0x5a462f0 |
| Write state | 0x530 | 0x11a0 | 3 enables inner check at +0x518 |
| Reply | 0x538 | 0x11a8 | 0x5a4fa00 |
| Stream | 0xd8 | 0xd48 | 0x5a50650 |
| Handles | 0xb8 | 0xd28 | 0x5a4c110 |

State 0 drops handles at +0x98 then the stream at +0. State 3
releases the header on inner 3 or the body on inner 5. The body path
also frees a nonempty allocation at +0x240 and clears +0x229.
State 4 can cancel the write, release its +0x1f0 allocation, then
release the +0x1c8 buffer, clear +0x1a9 and drop the reply. Both
suspended paths release the +0x188 allocation before stream and handles.
The landing pads preserve buffer and flag cleanup across the corresponding
helper failures. See [reply](../RE-012-node115-runtime-high-rpc-reply/)
and [counter](../RE-001-node115-counter-owners/) for the final handle's
0x64e72d8 slot to 0x5a8e750.

## Implementation and comparison

[rpc.rs](rpc.rs) models two awaits, a conditional move after send and
four Arc owners. Reader layout adapts the MIT [reader model](../RE-001-node115-connection-reader-drops/).
The name field, payloads and lifetimes are inferred. Stream, deadline,
write and response helpers are opaque. The comparator checks distinct
const-generic releases by word count and the shared writer by its
[server](../RE-001-node115-consensus-task-drop/) symbol.

| Start | Bytes | Raw equal | Fixed equal | Fields | LSDA bytes |
|---|---:|---:|---:|---:|---:|
| 0x5a5ae00 | 531 | 453 | 443 | 22 | 68 |
| 0x5a4c110 | 193 | 166 | 157 | 9 | 40 |

Only zero-filled four-byte PLT32 and GOTPCREL displacements with addend
-4 are excluded. Replay checks opcodes, sections, ordered destinations,
RELATIVE slots and resume PLT membership. Fixed FDE bytes outside CIE,
initial-PC and LSDA pointers agree, as do both LSDAs. Only one of 38
work-sized FDEs matches. Three of 61 handle-sized FDEs match fixed
bytes. 0x2a96c30 and 0x2c84be0 both use different Arc slots.

Each one-byte low-bit change, truncation, extension and twelve alternate
destinations fail. Switching payload state 5 to 4 changes byte +159,
switching inner write state 3 to 4 changes +51. Swapping the first
two handle types preserves both texts but changes three bindings.
Removing the conditional move omits both flag clears and gives 517 bytes.

## Replay

From repository root on x86-64 Linux with rustc 1.95.0, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7, first replay the
[outbound worker](../RE-001-node115-outbound-worker-drop/) for the cached
reference scan, locked dependencies and frozen lists. No captured execution.

```sh
set -eu
p=research/work-items/RE-001-node115-gossip-work-drop
for x in a b; do
    d=work/counter-$x
    bash "$p/build.sh" "$d/rpc" "$d/deps"
    python3 -B "$p/compare_rpc.py" "$d/rpc" "$d/worker/members.tsv" >"$d/rpc/run.log"
    diff -u "$p/offline.log" "$d/rpc/run.log"
done
for f in normal.o wrong.o swap.o write_state.o borrow_only.o members.tsv; do
    cmp "work/counter-a/rpc/$f" "work/counter-b/rpc/$f"
done
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 python3 -B -m pytest -q tests/test_{gossip_rpc_connections_local_state,gossip_rpc_request,node_runtime_high_rpc_reply}_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append `--write` to the comparison to regenerate records.json.
[Replay log](offline.log) includes the output list digest.

## Inventory and gaps

Only 0x5a5ae00 moves from open to relocation-qualified. The client
and reply already have node-runtime entries. Within 10,075 disjoint
review intervals, node-runtime has 771 bodies spanning 569,595 bytes,
167 raw, 564 relocation-qualified, three unequal extents, one placed
and 36 open. This frozen review cannot establish a final denominator.
No registry or gate change. Joint helper build, CIE, exact types and
linked ELF remain open. Next compare the shared read and write states
in the consensus counterpart at 0x5a5b3b0.

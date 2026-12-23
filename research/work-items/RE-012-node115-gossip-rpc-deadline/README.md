# RE-012 #3927 | Which RPC deadline releases the in-flight operation?

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 7e86004496f852e1a2b14986f1a6089ac4dee615. Static ELF
virtual addresses, exclusive ends. The [function inventory](../RE-012-node115-node-runtime-function-inventory/inventory.tsv)
assigns both private callees to group C via 0x5a60a50. The earlier
[connection-task probe](../RE-001-node115-connection-task-drops/README.md)
compared both wrappers with an opaque report and left them unregistered.
This packet tests a concrete Tokio timeout, binds the four downstream
cleanup bodies and checks the parent's move and unwind sites.

## Evidence

The poll at 0x5a60a50..0x5a61e38 loads the 17 bytes at 0x93ab60
(`gossip_handle_rpc`) via 0x5a60af9. At 0x5a60b31 it materializes
0x4034000000000000 (20.0 as f64) for +0x650. The work starts at +0xe8.
0x5a60bcb..0x5a60bdd copies 0x568 bytes to +0x688, 0x30 into the
inner future at +0x658. 0x5a60dff sets up a 0x5d8-byte copy to
+0xc00. This fits a 0x70-byte timer prefix and the same work size.
The poll calls 0x5a41860 at 0x5a61763 and 0x5a61d8f. Its cleanup
also calls 0x5a5ae00 at 0x5a61db1 and 0x5a61dc7 on stack temporaries.

| FDE | Frame base in poll | State byte | Initial work | Suspended child | Raw | Fixed |
| --- | --- | --- | --- | --- | --- | --- |
| 0x5a445b0..0x5a44611 | +0xd8 | +0x11e0 | +0xe8 | +0x658 | 84/97 | 81/81 |
| 0x5a44a10..0x5a44a54 | +0x658 | +0x11da | +0x688 | +0xc00 | 58/68 | 56/56 |

All offsets in the table are relative to the poll. State 0 drops
the initial work, state 3 descends into the child, and other states
return. The middle wrapper inlines the inner decision. The timeout
drop clears the wrapper flag at poll +0x11d9 on return or unwind
through the caller's cleanup code. At 0x5a61dcc the poll clears that
flag, sets the inner state to 2 and calls 0x5a44a10 at 0x5a61ddf.
It then sets the middle state to 2 and calls 0x5a445b0 at 0x5a61df1.
These states suppress a second release.

## Implementation and comparison

[The async model](src/lib.rs) adapts the repository's
[nested timeout probe](../RE-012-node115-nested-timeout-drops/)
and the read deadline shape of 0x5a49c40.
The metadata, boolean and fallible Work destructor are layout hypotheses.
The independently compiled vendored Tokio 1.53.1 timeout drop at
0x5a41860 calls the operation at +0x70, uses timer 0x5a52490 and
calls Sleep 0x5a423a0 on unwind. The scheduler handle at 0x5a4f0e0
is checked as well. These four supplemental matches add no windows.
[census.json](census.json) records the caller hash, instructions,
object symbols, RELA offsets, target bytes, FDEs, decoded CFI,
LSDA bytes and GOT destinations. [bodies.bin](bodies.bin) contains
unplaced compiler sections. Direct calls use PLT32 and slot references
use GOTPCREL, both four bytes with addend -4. The comparison verifies
each symbol and target, including the _Unwind_Resume import at 0x63f0a50.
Placement takes addresses from #115. It does not predict linker layout.

Two independent object builds agree. Together the two wrappers
have 142/165 raw bytes equal and 137/137 fixed, seven direct fields
placed. Only 0x5a445b0 enters the shard. The window for 0x5a44a10 is held by
[state-three-flag](../RE-001-i3929-state-three-flag/), so the inner body
is supplemental here. Each body has one exact FDE and one matching STT_FUNC extent.
The verifier rejects one-bit changes at every byte, shorter and longer
bodies, shifted destinations and replacing timeout with work. Reducing
Work by eight bytes changes 11 fixed bytes of the 97-byte middle body
and shortens the inner to 64 bytes. The opaque Work drop is 129 bytes
against 531 at 0x5a5ae00 and receives no credit.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. The builds use release optimization,
overflow checks, one codegen unit and locked offline dependencies.
No captured program or compiled probe is executed.

```sh
p=research/work-items/RE-012-node115-gossip-rpc-deadline
bash "$p/build.sh" work/rpc-a
bash "$p/build.sh" work/rpc-b
for opt in '' -O; do
    python3 -B $opt "$p/census.py" work/rpc-a work/rpc-b >work/rpc-check
    diff -u "$p/offline.log" work/rpc-check
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m pytest -q tests/test_register_census_delta.py tests/test_node_runtime_function_inventory_115.py
```

Initial generation adds --write to the census command and retains
stdout as offline.log. Run python3 -B "$p/register.py" once followed
by make catalogue. The full poll, operation, indirect waker dispatch,
external callees, CIE and linked data placement remain open. No gate
change. Next test the two suspension paths in 0x5a5ae00 against the
header and payload read cleanup at 0x5a47120 and 0x5a462f0.

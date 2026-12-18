# RE-011 #3922 · Four-field eth_call reader

Component evm-rpc. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on 1885f30f46, the adjacent RE-011-i3922-evm-rpc-server-macro
experiment and the frame comparator from RE-011-i3922-using-big-blocks.
New probe code is MIT. Dependencies retain their own licenses.
One complete first-party reader comparison. No gate change.

## Reproduce

From the repository root on Linux x86-64, with rustc 1.95.0 (59807616e,
LLVM 22.1.2), binutils 2.42, Python 3.12.3, Capstone 5.0.7 and pyelftools
0.33. Only the locked fetch needs registry access. Use fresh paths.

```sh
set -e
p=research/work-items/RE-011-i3922-eth-call-visitor
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-i3922-evm-rpc-server-macro/Cargo.toml
bash "$p/build.sh" work/call7negative baseline
python3 -B "$p/baseline.py" work/call7negative >work/baseline7.log
cmp "$p/baseline.log" work/baseline7.log
for d in work/call7a work/call7b; do bash "$p/build.sh" "$d"; done
python3 -B "$p/check.py" work/call7a work/call7b >work/call7.log
cmp "$p/offline.log" work/call7.log
objdump -d -Mintel --start-address=0x1f82690 --stop-address=0x1f83eaf artifacts/node/115/hl-node
```

The locked server harness uses jsonrpsee 0.26.1, alloy-rpc-types-eth
2.1.1, alloy-primitives 1.6.1, serde 1.0.229 and serde_json 1.0.152.
Builds are offline, opt-level 3, overflow checks enabled, ThinLTO,
16 codegen units, v0 names and saved objects. The same vendor directory
name and remapped compiler paths as the macro packet are important.
A preliminary crates.io-cache build reproduced the code but failed eight
data checks. It receives no credit. No compiled program or capture runs.
To refresh the unplaced visitor and records, add --write to check.py.
Its separate --register option uses the shard upsert tool after checking
for overlap across all shards.

## Observation and interpretation

The request poll [0x2d087e0] calls 0x1d74100 at 0x2d08962. That wrapper
calls the visitor at 0x1d7414e. FDE 0x10c759c covers the ELF interval
[0x1f82690, 0x1f83eaf). CIE, CFA program, personality, exception types,
filters and all 51 LSDA rows at 0x1e0f1c agree. The compiler symbol
identifies the four fields as TransactionRequest, optional BlockId,
optional state overrides and optional boxed BlockOverrides. Target
diagnostics name request, block_id, state_overrides and block_overrides
at 0x5d66bc, 0x459c80, 0x5d66fa and 0x5d6709 respectively.

The original harness produces 5,946 bytes. Its block override cleanup
calls the BTreeMap destructor. In the target the cleanup reads a tree
at offsets 0xc0 through 0xd8 of the boxed object, initializes an iterator
and calls 0x2444fa0 at 0x1f830e6 before the 0x138-byte deallocation.
Retaining a separate function pointer for next on an owned u64 to B256
iterator changes inlining. This produces the same cleanup in the reader,
including the call to dying_next at relocation +2647. The function
pointer is a compiler experiment only. The server method stubs supply no
evidence of execution semantics.

## Results and limits

One relocation-qualified body, zero raw-identical bodies. Both builds
produce the same 6,175 bytes, with 5,683 equal raw and 5,655/5,655
equal outside 42 PC32, 59 PLT32 and 29 GOTPCREL fields of four bytes
each. visitor.bin contains the compiler bytes. records.json preserves
both hashes, field offsets and addends, resolved targets, raw differences,
frame records and the hashes of the recursively extracted object graph.
The graph is regenerated under work/ on each replay.

The macro packet's recursive checker reports 96 equal references and
zero wrong data references. It leaves 12 memcpy, five allocator and
two unwind references open. Fifteen fields have differing callees in
this build, eleven to 0x1d75420, two to 0x1e26230 and one each to
0x5c56b60 and 0x2444fa0. The iterator helper is 942 versus 938 bytes.
None of the helpers, duplicate instantiations or the existing wrapper
are counted again. The checks reject an altered opcode, omitted field,
shortened FDE, altered request string, vtable size and panic line, and
each of five shifted jump targets. A changed iterator call still passes
masking but fails the destination check. Whole-module identity and
link placement are open. Next compare the two 0x1e26230 request-map
calls and the four-byte iterator extent difference.

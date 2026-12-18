# RE-001 #3906 · Delegations user_to_delegations sequence visitor

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference cd48e6e269. Which nested map does the second Delegations
path read, and why are there two distinct row cleanups?

## Evidence

[delegations.py](delegations.py) checks ELF virtual addresses, direct
calls, FDE extents, data references and displacements. The parent at
0x1efb210 references `user_to_delegationsstruct Delegations with 2 elements`
at 0x1efb92e and `validator_to_state` at 0x1efbc1e. The latter goes
through 0x2d85f70 to [0x27edd50](../RE-001-node115-validator-state-27edd50/).
Calls at 0x1efb5fb and 0x1efb772 instead reach 0x2d99a30, whose call
at 0x2d99b21 enters **[0x2813ce0, 0x2813f8f)**. Its tuple read at
0x2813d8c reaches 0x1de6fc0. This calls the key reader at 0x1e3e180
and the inner map reader at 0x2d6ea20.

| Inner path | Visitor | Element reader | Shared value reader |
|---|---|---|---|
| Sequence | 0x27db110 | 0x1dd27b0 | 0x1f65760 |
| Map | 0x27bb720 | 0x1dbcfb0 | 0x1f65760 |

At 0x1f65a2f and 0x1f65a3f the immediate bytes spell `locked_until`.
At 0x1f65a55 and 0x1f65a5f they spell `wei`. The one-byte cases at
0x1f65af3 and 0x1f65af8 compare w and t. The data at 0x6421f58
resolves to `struct Delegation with 2 elements` at 0x5d393f. The
visitor table at 0x64269b0 has slot +24 pointing to 0x2c7d2f0,
which references `struct Delegation`. Both object relocations and
linked destinations are checked. These observations support the
user_to_delegations assignment independently of field order.

The outer loop advances by 56 at 0x2813e48. NEG at 0x2813e58
overflows only for 0x8000000000000000 and JO takes the tree path
via 0x2470ac0. With zero, JAE skips deallocation. Otherwise the
shift and LEA at 0x2813e62 size the nested allocation at 48 bytes
per row. Outer allocation size uses IMUL by 56 at 0x2813e7e.
The duplicate-key arm loads 0x5f7454 and calls 0x2e322d0.

## Implementation and comparison

The [Rust probe](src/lib.rs) uses wave 5 SmallMap with RE-008 User,
Time, Wei and L1Map. The two transparent wrappers are build context.
Original type names, wrappers, field types and compilation partition
remain inferences. The Time model is a decoder layout stand-in.
A single wrapper at three codegen units also produced 687 bytes but
missed the NEG loop and register allocation. The three-u64 layout in
the earlier probe could reproduce the outer tuple alone and fails
to explain the two named fields.

One full visitor, zero raw-equal functions, one relocation-qualified.
621/687 bytes agree raw and 619/619 agree outside 17 four-byte
PC32, PLT32 and GOTPCREL fields with addend -4. [census.json](census.json)
records exact offsets, destinations, raw differences, symbol, CFI
and 64 matching LSDA bytes. Two clean builds reproduce [bodies.bin](bodies.bin).
Both one-byte extent shifts and changes to the entry, stride, overflow
branch and last call fail. Each redirected operand passes the masked
comparison and fails destination validation.

[offline.log](offline.log) also records uncredited helper comparisons.
The vector drop at 0x277b170 and the visitor both use 0x2303500.
Its JO and early return differ from the JNO and trailing return at
0x277a530 used by the visitor's other cleanup. Both bodies are 44
bytes with the same two destinations. Exchanging them fails. The
outer tuple table resolves to 0x26a13d0 via 0x6421a78 + 24. Both
inner element readers independently lead to the same compiled
Delegation reader, 1822/2039 raw and 1811/1811 outside fields.

The intervening map reader 0x2d6ea20 remains 2339 vs 1739 bytes
(source vs target). Builder 0x2da69a0 differs in 141 non-field bytes
out of 587 total and tree cleanup 0x2470ac0 in 14 out of 845.
Custom error and peek_error differ in length. Other paths, transitive
calls, data, CIE and final placement remain open. Next isolate the
inlining of the inner map arm. No denominator or gate change.

## Reproduce

From the repository root with cached locked dependencies, Linux x86-64.
[check.sh](check.sh) records tool versions and uses rustc 1.95.0,
ThinLTO, overflow checks, v0 mangling and saved objects. Static only.
Neither the node nor the probe runs.

```sh
p=research/work-items/RE-001-node115-user-delegations-2813ce0
bash "$p/check.sh" >work/user-delegations.log
cmp work/user-delegations.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2813ce0 --stop-address=0x2813f8f artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x1f65a00 --stop-address=0x1f65b00 artifacts/node/115/hl-node
```

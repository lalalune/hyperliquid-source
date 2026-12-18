# RE-008 #3926 · Which IPv4 writer does ValidatorIPMismatch reach?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. This extends the
[error field build](../RE-008-node115-error-fields/README.md) and
uses the [staking helper comparison](../RE-008-staking-disabled-ip/comparison.json).
The [build](build.sh) pins the input model and both comparison inputs.

## Observed edges

At 0x25fbf66 and 0x25fbf80 the consensus error serializer calls
0x262ce10 and 0x262c860. The node_ip writer jumps from 0x262cecc
to 0x26a71c0. The expected_ip writer calls that same function from
0x262c91d. It selects two bytes at 0x5f3ede (`Ip`), writes colon
without space at 0x26a723f and calls 0x25bd380 at 0x26a7250.
The writer tests the result and uses the saved vector pointer in
rbx when appending the closing brace on success.

The [pretty writer](../RE-008-staking-node-ip/README.md) calls
0x25bd500 at 0x26a7483. Both 382-byte IPv4 functions pass the
non-relocation comparison. The bytes placed for the compact call
fail at the pretty address. The address distinction comes from the
parent call and placements. No twin credit is added.

Two [peer log](../RE-012-node115-gossip-stream-disconnect/README.md)
calls at 0x25f42a8 and 0x25f7011 also target the compact writer.
I assign this shared NodeIp serializer to transport, following the
NodeIp serializers at 0x26a7660, 0x422fe40 and 0x5a2fa70. This
classification is inferred. It does not establish a defining file
or exclusive ownership by any caller. No consensus gate changes.

## Rebuild

[roots.rs](roots.rs) retains the compact and pretty IPv4 serializers,
socket and IP address formatters and the NodeIp derive in the error
enum probe. The scratch build inlines the line writer's write method
and serde_core serialize_entry. The borrowed writer and serde_json
compact formatter are hypotheses. No private crate layout is assumed.

Two builds agree across the following complete FDEs and STT_FUNC
sections. [offline.log](offline.log) includes all relocation endpoints,
body digests, frame comparisons and both repeats. [bodies.bin](bodies.bin)
and [census.json](census.json) register only the new first row.

| Start | End | Inferred role | Raw equal | Fixed equal | Fields |
|---|---|---|---:|---:|---:|
| 0x26a71c0 | 0x26a732d | NodeIp compact | 333/365 | 333/333 | 8 |
| 0x25bd380 | 0x25bd4fe | IPv4 | 358/382 | 350/350 | 8 |
| 0x25be0d0 | 0x25be1f2 | format_u8 | 234/290 | 234/234 | 14 |
| 0x25bf330 | 0x25bf558 | escape | 512/552 | 512/512 | 10 |
| 0x231e050 | 0x231e0de | reserve | 130/142 | 130/130 | 3 |
| Four error fields | see linked packet | same five caller operands | 1418/1573 | 1413/1413 | 40 |

Each displacement is the destination minus four minus the field VA.
The parent has one PC32 literal and seven PLT32 transfers. The
[census](census.py) checks the compact key and all 200 decimal pair
bytes on both sides, the shared escape and reserve symbols, and the
three calls to the octet formatter. For the last three helpers it
reuses the pinned relocation destinations after comparing object
hashes, offsets and kinds. All 3,304 placed bytes agree. All nine
CIEs and CFI streams match excluding frame links, PC and trailing
zero padding. No LSDA or vtable dispatch in the new parent.

The verifier rejects truncation, extension and 3,304 individual
low-bit flips after placement. Masking alone misses the 332 bytes
inside RELA fields. Renaming Ip to Ix leaves the 365-byte object
unchanged but fails the key comparison. Using 16 codegen units
instead of four gives 368 bytes with a vector pointer reload.

The 0x25fbb90 parent remains 10,440 versus 10,646 bytes. Its field
calls are checked in the object, without claiming its full layout.
The hex and hardfork calls, allocator internals, deeper panic data,
other peer callers and exact source types remain outside this result.

## What agrees in the unequal caller?

[arms.py](arms.py) follows all 46 signed offsets from 0x5f0c44 and,
independently, the 46 table relocations of the compiled method.
For each tag it follows direct jumps, takes the fall-through of
conditional branches and stops at the first return. The log gives
the tag, target and object entries, instruction counts, normalized
operands and actual calls. Object call sites are section offsets.
The last column of each edges row abbreviates symbol hashes.

All 46 selected paths agree on variant literal and length, delimiter
sequence, ordered keys and modeled payload offsets. For example,
ValidatorIPMismatch at 0x25fbe97 uses +1 for validator, +21 for
node_ip and +25 for expected_ip. TxUnexpectedBroadcaster writes
tx_hash at +21 before broadcaster at +1. The two RPC strings use
pointer and length at +16 and +24. Numbers in arms 40 and 41 both
come from +8, despite distinct target decimal calls at 0x25fc429
and 0x25fc89d.

These are operand traces conditional on the chosen paths and helper
roles. They do not prove path feasibility, reserved capacity, error
propagation, or actual output. The reader tracks register moves,
constant offsets and payload loads, clearing volatile registers at
calls. It treats direct and wrapper calls for a field alike, checks
four implicit keys in the helpers, treats a one-byte append of a
closing brace as a store and compound end as two closing braces.
The object passes some integers by value and the target by address.
For the two Equivocation strings the object passes pointer and length
at +8 and +16 relative to each String. The target passes the String
base. Integer formatting and the subsequent copy are treated as one
number operation, without comparing the formatted data.

Swapping QcNoQuorum and TcNoQuorum in the probe leaves the 10,440-byte
object unchanged and changes exactly traces 7 and 8. Replacing the
new_block displacement 32 with 8 at 0x25fc063 in a memory copy
changes only tag 16. Neither control modifies the captured ELF.

## Replay

From the repository root on Linux x86-64 with rustc 1.95.0,
Python 3.12, pyelftools and Capstone. Locked offline dependencies,
ThinLTO, O3, PIE and overflow checks. No probe or captured program runs.

```sh
p=research/work-items/RE-008-node115-error-ip
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/roots.rs"
bash "$p/build.sh" >work/error-ip.log
cmp "$p/offline.log" work/error-ip.log
objdump -d -Mintel --start-address=0x26a71c0 --stop-address=0x26a732d artifacts/node/115/hl-node
```

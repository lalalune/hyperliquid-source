# RE-005 #3912 · GasAuctionChange in the VoteGlobalAction F tuple

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `action-wire`, dependency `vendored-crates`. Source base
`7f21f18d2f99514a8d8d5c84635931ecb883bada`. Static comparison only.
Does serde's buffered tuple field method reproduce 0x4675050, including
the error paths of the three optional fields and cleanup of partial data?

## Evidence

Coordinates are ELF virtual addresses, ends exclusive. The tagged JSON
VoteGlobalAction at 0x46bd4e0 indexes table 0x7d73ac. Signed entry 30
leads to the F arm at 0x46be4d1. The call at 0x46be4e2 constructs the tuple
via 0x471cb10. On success the code passes GasAuctionName from +48 to
0x4675d80 and the address at +8 to 0x4675050. The second call starts at
0x46be53e, tests the returned pointer and takes distinct success and
error edges. The complete callee FDE covers [0x4675050, 0x46755a0).
[comparison.json](comparison.json) stores the caller block, FDE, CFI
program, LSDA, literals, destinations and all difference offsets.

| Observation | Inferred Rust model |
| --- | --- |
| First word equal to 2 selects tag 18, index 0, name D | GasAuctionChange::D, unit |
| Other valid values enter a four-field buffer, capacity 320 bytes | GasAuctionChange::E(GasAuctionChangeParams) |
| +16 and +24, single words into 0x466fd10 | d and i, optional Unvalidated nonzero u64 |
| +0 and +8, two words into 0x4670310 | s, optional Unvalidated u64 |
| +32, key m and length one to 0x45a7a30 | m, Unvalidated u64 |

The fields are appended in d, s, i, m order. The three optional results
test tag 28 and share the error block at 0x46752fe. The final field uses
the [same writer as RawMarginTier.lowerBound](../RE-005-i3912-vote-buffered-words/README.md).
The code boxes tag 26 with the struct name and its fields, then wraps
it with tag 20, index 1 and E. Both variants append one 64-byte Content
to the tuple. The vector grows on equality of length and capacity.
On error the loop at 0x4675320 drops completed 80-byte pairs before freeing
the buffer. Unwind paths include the call to 0x46ef1c0 at 0x4675523.
The matching body confirms a reconstruction of the
[parameter layout](../RE-005-i3912-gas-params/README.md) and
[conditional variant](../RE-010-node115-gas-auction-change/README.md).
The meanings of the letters and decoder acceptance remain unknown.

## Implementation and limits

`build.sh` and `model.patch` work on disposable copies of the MIT
RE-010-alt-action-serializers harness, the repository's node115 alternate
action serializer and pinned dependencies. The profile follows
RE-005-vote-cleanup-50cd9b0 with one Cargo job. The lock file comes from
RE-010-i3912-action-serializers-rmp0814. The scratch rmp 0.8.14 and
rmp-serde 1.3.0 use that probe's inline and marker return adjustments.
The serde 1.0.229 scratch copy adds an inline hint to buffered
serialize_newtype_struct. All licensed dependency originals are unchanged.

The enum and surrounding calls supply real generic instantiations. L1VoteText,
VoteToken, distinct text and quantity wrappers, retained method pointers and
the HH, JJ and window adapters are code generation choices for the enclosing
serializer. Their exact types or implementation in the node are unknown.
Only the compiler-generated SerializeTupleVariantAsMapValue::serialize_field
section for GasAuctionChange is measured. Keeping lower_bound bare in the
earlier scratch build inlined m and produced 1603 bytes. Wrapping lower_bound
in Unvalidated reproduces the separate call and 1360-byte extent. The outer
serializer remains unclaimed.

Two locked builds produce identical [unplaced object bytes](bodies.bin)
and comparison records. 1210/1360 bytes agree raw. All 1204/1204 bytes
outside 39 compiler RELAs agree. Every field is four bytes with addend -4.
Eight PC32 operands resolve to matching literals, 14 PLT32 calls include
two _Unwind_Resume calls via the checked jump slot, and 17 GOTPCREL calls
resolve through seven checked RELATIVE slots. The two source links are
checked separately against the object outside those same fields. Address
assignment and symbol hashes vary. FDE programs agree after excluding
header pointers and trailing DW_CFA_nop padding. All 128 LSDA bytes agree.

Of 13 distinct internal callees, nine match outside their own relocations.
The two grow_one instantiations each span 100 bytes in the linked probe
and target. No code equality is claimed for those two or for malloc
(178/194 bytes, probe/target) and sdallocx (152/165). Recursive operand
closure, source equivalence outside this function, final placement,
runtime effects and whole-node identity remain open. No additional helper
or completion gate is requested. The next question is whether alternate
partitions of the Unvalidated writers also reproduce the parent.

## Integration rebuild

The integration source at `1895f8c2f370a00094eb8c97e233cb339ea51498`
and `6c07d18afdf60e6e6976350c6d0d39618ef94352` changes types.rs
and the shared rebuild.py relative to the original source. A fresh
Rust build of the integration source
with the native jemalloc archive from the tagged JSON build reproduced
the same object, references, unwind data and helper comparisons as the
two original builds. Its enclosing serializer is still 7870 bytes.
The [tagged JSON probe](../RE-005-i3912-vote-tagged-json/README.md)
reproduces the 7861-byte parent in a separate profile.

A further rebuild used `3ec973d625a1aced38545d4d46000651ed099323`.
Its updated src/hex.rs changed a pinned input and initially caused
the replay to reject provenance. The complete captured function,
compiler relocations, helper comparisons, CFI and LSDA reproduced
unchanged. The verifier now checks the three tested combinations of
types.rs, rebuild.py and hex.rs together. It rejects all five other
combinations of the observed file versions. [offline.log](offline.log)
includes the additional build and the previous and current comparisons.

## Reproduce

Use Linux x86-64 and Rust 1.95.0, GNU patch and binutils, Python 3.12,
Capstone 5.0.7 and pyelftools 0.32. From the repository root with
hydrated #115 and two fresh work directories, run the following commands.

```sh
p=research/work-items/RE-005-i3912-vote-gas-tuple
bash "$p/build.sh" work/gas-a
bash "$p/build.sh" work/gas-b
python3 "$p/verify.py" --builds work/gas-a work/gas-b
python3 "$p/verify.py"
python3 tools/run_tests.py --only tests/test_action_wire_vote_gas_tuple_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The first verifier invocation extracts both builds. The second uses the
archived bytes and RELA records. Controls reject altered extent, code,
all 39 displacements, all seven GOT bindings, all eight literals and the
first tuple writer. The unit test shows why the displacement checks matter
even when the masked comparison succeeds. [offline.log](offline.log)
contains both build logs, versions and check results. No node code runs.

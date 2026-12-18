# RE-005 #3912 · Pretty JSON for Q, hhh, u and setFundingMultipliers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is which outlined writers the action-wire calls below select.
Reference checkout 59e6f51039. These are Serde dependency instances.
Following the existing [pretty vote packet](../RE-005-i3912-pretty-vote-variants/),
allocate them to foundation / vendored-crates. No first-party or gate credit.

## Evidence

Addresses are ELF VAs. Call sites are E8 instructions in the two named
caller FDEs. Each range is a complete .text FDE, exclusive end, with
matching compiled symbol length, CIE and CFI and no LSDA. The first
three calls are in VoteGlobalAction at 0x53bf840. The fourth is in
Hip3DeployAction at 0x519d650.

| Site | Last key | Target range | Raw | Outside fields | Fields |
|---|---|---|---:|---:|---:|
| 0x53c0fbf | Q | 0x5118ac0..0x5118df5 | 744/821 | 737/737 | 21 |
| 0x53c1e9a | hhh | 0x5118ff0..0x511944d | 1036/1117 | 1025/1025 | 23 |
| 0x53c1641 | u | 0x5121ef0..0x512231f | 999/1071 | 991/991 | 20 |
| 0x519e1b7 | setFundingMultipliers | same 0x5121ef0 | shared | shared | shared |

Two compiled candidates match each caller outside object fields.
The replay checks table and string operands, the variant name and key,
then follows the compiler's PLT32 symbol at the exact call offset. One
candidate for each caller yields zero matches. The others yield three
and one. Both edges into 0x5121ef0 give the same unplaced bytes,
fields, resolved operands and nested comparisons. Count this once.
Q has the same object hash as the existing
[layout comparison](../RE-005-i3912-alt-serializers-layouts/) and is a
control only. The two new bodies have 2,035/2,188 raw and 2,016/2,016
fixed bytes equal. Zero raw matches, two relocation-qualified.
The 43 displacements are four bytes each with addend -4 from the
unlinked ELF objects. Each has a destination check. See [census](census.json),
[object code](bodies.bin) and [two-build output](offline.log).

## Interpretation and limits

The source instances open a tagged map and serialize the inner value.
Q uses `Option<u64>` via serialize_entry at 0x5098b20. The second escape
call for hhh agrees with the inlined optional text writer. The map
models for u and setFundingMultipliers both delegate to collect_seq
at 0x5012860. Their common output does not identify the original
Rust types. The same-build collector is 2,109 versus 2,080 bytes.
The order of all 30 calls agrees, including one iterator step at
0x5137a30, two escapes at 0x50a3510, twenty reserves at 0x5963a10,
five memcpy imports and two overflow panic slots. All 25 non-imported
callees match outside their own relocations. The replay separately rechecks the
[pair-store collector](../RE-002-i3929-pair-store-json-seq/) against
0x5012860. Its stand-in model leaves the local mismatch open.
All other writer helper bodies checked here qualify outside their fields.
The panic messages and source coordinates are checked, with path suffixes
for the different Serde JSON source roots. No vtable operand was identified.
Nested relocation and unwind closure, final placement, compiler provenance
and behavior remain open. No caller or helper bytes are added.

At 0x53c017a the nnn call also reaches 0x5118ac0. Its selected
`Option<Quantity>` instance is 1,060 bytes, so the Q result cannot
establish that payload. At 0x53c086f the jj instance is 821 versus
1,037 at 0x51215f0. Both negative results stay in the log. Next
compare inlining of the u8 decimal conversion at 0x512173e.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone,
pyelftools, GNU binutils 2.42 and rustc/Cargo 1.95.0. The existing
MIT build script copies the locked RE-010 serializer model, enables
seven map fields in the scratch copy and compiles both JSON formats.
It uses ThinLTO, overflow checks, 16 dependency units, 3 final units
and saved objects. Use fresh work/m26. Static only. Neither linked
harness nor captured node is executed.

```sh
d=research/work-items/RE-005-tagged-json-5118ff0
(cd "$d" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d --no-show-raw-insn --start-address=0x5121ef0 --stop-address=0x512231f artifacts/node/115/hl-node
bash research/work-items/RE-005-i3912-pretty-vote-variants/build.sh work/m26
python3 -B "$d/census.py" work/m26/first work/m26/second >work/m26/replay
diff -u "$d/offline.log" work/m26/replay
```

The comparison rejects every single-byte XOR-1 change, each omitted
field and lengths one byte too short or long. Destination checks use
the measured placement. Append `--write` for regeneration and
`--register` for the dependency delta through register_census_delta
in dep-vendored-crates-06. Run `make catalogue` after registering.

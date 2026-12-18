# RE-005 #3912 · VoteGlobalAction jj writer at 0x51215f0

Action-wire call, foundation / vendored-crates allocation following
[the neighboring JSON instances](../RE-005-tagged-json-5118ff0/).
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree accd9dbfc8. Question: does the jj branch write one
unsigned byte through Serde's tagged newtype writer?

## Observations

All addresses are ELF VAs. In the 11,776-byte VoteGlobalAction FDE
at 0x53bf840, the code loads the 16-byte name at 0x454da0 and the
two bytes jj at 0x924a15, supplies index 0x3a and calls 0x51215f0
at 0x53c086f. The call displacement starts at caller offset 0x1030.
The whole callee FDE is [0x51215f0, 0x51219fd). Both linked builds
have matching length, CIE and CFI and no LSDA.

At 0x512173e the writer zero-extends the byte at r14. Above 99 it
computes the hundreds digit with a multiply by 41 and shift by 12,
subtracts 100 times that digit and indexes a 200-byte decimal pair
table. For 10 through 99 it indexes the same table directly. Values
below 10 use the single digit path at 0x5121781. The two PC-relative
operands at offsets 371 and 413 both reach 0x91b2fc. The verifier
follows both accesses to the linked symbol in each build and checks
the full table against the node and the pairs 00 through 99. A static
model checks all 256 inputs including 9/10, 99/100 and 255.

## Source and comparison

In the scratch copy of the RE-010 Rust serializer harness, change
only the jj payload relative to the map model from
[pretty vote variants](../RE-005-i3912-pretty-vote-variants/).
The bare u8 control gives 281 and 821 bytes. With `Plain<u8>`, a
wrapper forwarding Serialize to the scalar, the two caller candidates
give 725 and 1,037 bytes. Both callers agree with the node outside
relocation fields and pass the switch and literal checks. Only the
second PLT32 symbol fits. The match supports the unsigned byte
interpretation. It cannot recover a unique source type or module name.

One distinct extent, zero raw matches and one relocation-qualified.
954/1,037 bytes agree raw and all 945 fixed bytes agree. The only
masks are 23 four-byte object relocations with addend -4. Checking
each destination and applying the measured placement gives 1,037 equal
bytes. The source blob stays unplaced. Every XOR-1 change at each byte,
each omitted field and both one-byte length errors fail. The key writer
at 0x510d230, escape at 0x50a3510, reserve at 0x5963a10 and three
panic routines agree outside their own relocation fields. The memcpy
import slot is 0x64df508. The panic locations use source suffixes
and line and column checks. No vtable access was identified. No
additional helper, twin, caller or gate credit. Nested relocations,
helper unwind, final placement and runtime behavior remain open.
Next compare the compact tagged writer for setOpenInterestCaps
at 0x5121bf0, where the map build is five bytes short.

## Reproduce

From the root on Linux x86-64 with Python 3.12, pyelftools,
GNU binutils 2.42 and rustc/Cargo 1.95.0. The script uses the locked
RE-010 graph, ThinLTO, overflow checks, 16 dependency codegen units
and 3 final units. Use fresh directories or retain the original m26
control. Static only. No target or linked harness execution.

```sh
d=research/work-items/RE-005-tagged-jj-51215f0
(cd "$d" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d --no-show-raw-insn --start-address=0x51215f0 --stop-address=0x51219fd artifacts/node/115/hl-node
bash research/work-items/RE-005-i3912-pretty-vote-variants/build.sh work/m26
bash "$d/build.sh" work/jj26
python3 -B "$d/census.py" work/jj26/first work/jj26/second work/m26/first >work/jj26/replay
diff -u "$d/offline.log" work/jj26/replay
```

See [log](offline.log), [fields and helpers](census.json) and
[object bytes](bodies.bin). Append `--write` for regeneration and
`--register` for the register_census_delta update to dep-vendored-crates-06.
Run `make catalogue` after registering.

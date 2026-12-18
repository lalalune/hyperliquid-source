# RE-005 #3912 · Which diagnostic does the fee key visitor use?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis. Follow the reader in
[the fee schedule packet](../RE-005-i3912-vote-fee-json/) through
one visitor and its error callee. The latter is outside the lane
and is compared only to explain this call. All windows already
have registrations. This packet adds no byte credit or gate change.

## Result

The 0x52690d3 call in 0x5268f00 goes to 0x546fda0..0x546ff41.
The visitor uses a jump table at 0x925c40. Seven pcmpeqb instructions
read 16 bytes each. Only the referenced 16 bytes of each compiler
constant pool entry participate. The remaining pool contents vary.
On the unknown-key path, 0x546ff14 loads an array at 0x64a9da0
and 0x546ff2c calls 0x4eff950 with the input slice and eight
expected keys. The eight pointer relocations and lengths resolve to
rates, tiers, referralDiscount, referrerKeep, destination,
extraDestinationFractions, stakeDiscountTiers and weighSpotVolumeDouble,
in that order.

The existing window node115-rmp-json-w13-4eff950 names a compiler
candidate for unknown_variant. We preserved it. In the control build
both unknown_variant and unknown_field produce the same 139 bytes
in their relocatable objects with the same seven relocation masks.
Both qualify against 0x4eff950..0x4eff9db, including 115 raw and
111 fixed bytes. At offsets 44 and 120 the target addresses are
0x444c91 and 0x443106. Both format records begin with the length
byte 15 and the text for an unknown field. The variant candidate's
records start with length 17 and fail both comparisons. The field
candidate passes both. This resolves the diagnostic role on this
edge independently of the registry label.

## Compiler experiment

The ten-unit [string and cleanup build](../RE-005-i3912-vote-fee-strings/)
has a 402-byte visitor. It omits the array address and length arguments.
[build.sh](build.sh) retains the generic unknown_field function pointer
in a copy of the probe. This restores the 417-byte visitor and the
original three fee bodies still match their saved object bytes.
The additional unknown_variant pointer in the control changes code
generation elsewhere, so only the two diagnostics from that control
are used. This is one sufficient context. The original crate graph
and precise compiler decisions remain unknown.

[check.py](check.py) follows the three roots' 168 relocations.
It checks the fixed bytes and extents at each of the 32 distinct
compiled destinations recorded by the original comparison, including
the string parser and tree destructor in the same build. The two
Expected vtable methods are checked separately. There are 14,849 raw
and 14,791 fixed matches over 15,963 bytes for those 32 destinations.
Some are themselves roots. Do not add these totals to registered
coverage. The [output](offline.log) lists VA, length, raw, fixed,
object body hash and symbol per destination.

For the visitor and its diagnostic, 492/556 raw and 488/488 fixed
bytes agree. All 17 four-byte PC32, PLT32 and GOTPCREL operand
positions have addend -4 and their target destinations are checked.
Both builds give eight equal CFI rows in total per build and no
exception tables at these two sites. Individual one-byte XORs and
both extent changes are rejected for each body. The broader 32-body
check stops at fixed bytes for nested calls. Imported functions,
transitive data and unwind bindings, the two executors and final
link identity remain open.

## Reproduction

Use rustc 1.95.0. First reproduce the preceding two packets to
obtain the locked family B, serde_json and allocator dependencies.
The second build uses the second family B and serde_json trees.

```bash
p=research/work-items/RE-005-i3912-vote-fee-visitor
for i in a b; do bash "$p/build.sh" work/new27-$i work/ptree27-$i work/fresh27-control work/pv27-$i; done
python3 -B "$p/check.py" work/pv27-{a,b} work/ptree27-a >work/replay27v.log
diff -u "$p/offline.log" work/replay27v.log
objdump -d -Mintel --start-address=0x52690d3 --stop-address=0x52690d8 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x546fda0 --stop-address=0x546ff41 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4eff950 --stop-address=0x4eff9db artifacts/node/115/hl-node
```

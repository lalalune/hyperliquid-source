# RE-011 #3918 | Address-keyed precompile results at 0x5056520

Component evm, Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference b3fa30f8f7. Which nested specialization calls the precompile
pair writer twice, and can the caller and both levels agree in one build?

## Observations

All extents are ELF virtual addresses with exclusive ends. The direct
call at 0x5084cf4 in 0x5084b90..0x5084dc9 reaches 0x5056520..0x5056bda.
The latter copies 72 bytes from RSI, compares the first word to 2
and uses paired ranges or a count at +64. At 0x5056603 and 0x505660c
the row stride is 56 bytes and the second element begins at +24.
0x50566c8 and 0x505698a call 0x4e2f320 on the key. The inner ranges
use stride 88 at 0x50567dd and 0x5056a2f. The two calls at 0x505683a
and 0x50568ad go to 0x5056020..0x505651c. See the earlier
RE-011-evm-outcome-5af5b00 for that function's field evidence.

## Model and results

The Rust model nests the earlier deque and BTreeMap pair iterator under
a 20-byte H160 key. The implementation is an experiment in compiler
lowering. The option around the constructed iterator always contains
a value. Removing this intermediate produces 1,757 bytes and separates
the stores to unused iterator storage on the two paths. The intermediate
lets LLVM share the stores. It provides no evidence of an optional
wire value. retain.rs preserves both serde monomorphizations by taking
their function addresses. The model tests empty and nonempty sequences,
two distinct keys, the nested JSON value and both layout offsets.

| Function | Raw equal | Outside RELA | Role |
| --- | ---: | ---: | --- |
| 0x5084b90 serialize_entry | 538/569 | 533/533 | existing node115-dcopy-5084b90 |
| 0x5056520 collect_seq | 1667/1722 | 1654/1654 | new serde dependency only |
| 0x5056020 collect_seq | 1226/1276 | 1208/1208 | prior packet, same object bytes |

Only 0x5056520 receives credit. Both builds have one complete STT_FUNC
and one matching FDE at the new range, matching CFI and no LSDA.
The 17 PLT32 operands have width four and addend -4. Three resolve to
the tree next helper at 0x51356d0, two to the address writer, two to
the inner sequence and ten to reserve at 0x5963a10. census.py checks
all instruction boundaries and destinations, symbol consistency, the
caller edge to the exact object section and both inner edges to the
previously recorded bytes. The inner helper's 17 offsets and destinations
agree with the previous report. The caller check includes its own nine
RELA fields, without claiming its data and panic bindings. Numeric
ThinLTO promotion suffixes are removed after checking symbols.
No other text differences are permitted. bodies.bin contains unchanged
compiled text. census.json preserves raw differences, targets, helper
comparisons and unwind programs. offline.log includes short, long,
shifted extent, field omission and single-byte mutation controls.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0 (59807616e), LLVM 22.1.2. From the repository root
with cached locked dependencies, run offline. build.sh uses three
codegen units and ThinLTO on the parent compact build's dependencies.

```sh
J=research/work-items/RE-011-evm-nested-5056520
B=research/work-items/RE-011-evm-wire-json-5b61290
D=$(mktemp -d work/XXXXXX)
(cd "$J" && sha256sum -c MANIFEST.sha256)
for n in a b; do
    bash "$B/build.sh" "$D/compact-$n" compact 2
    bash "$J/build.sh" "$D/compact-$n" "$D/nest-$n"
done
bash "$J/build.sh" "$D/compact-a" "$D/direct" direct
bash "$J/build.sh" "$D/compact-b" "$D/nest-test" test
for n in a b; do
    python3 -B "$J/census.py" "$D" "$n" > "$D/$n.log"
    cmp "$J/offline.log" "$D/$n.log"
done
objdump -d -Mintel --start-address=0x5056520 --stop-address=0x5056bda artifacts/node/115/hl-node
```

For initial registration use --write on the first census, then
python3 -B "$J/register.py" and make catalogue.

## Limits

The 552-byte tree helper matches outside its fields and is already
registered. Address serialization measures 822 bytes against 814,
and reserve 127 against 142. The previously registered address copy
does not resolve the difference in this build. The inner writer's
input and result helper identities, concrete application types, key
semantics, transitive data and vtable references, final link, unwind
placement and complete EVM extent set remain open. Static only.

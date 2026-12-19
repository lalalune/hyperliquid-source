# RE-005 #3912 · Grouping, OutcomeArgs and SettleQuestion2

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8fd44d014f plus [the fallible writer build](../RE-005-outcome-fallible-50c0580/).
Which serializers account for both Grouping writers and two more
MessagePack outcome payloads? Static ELF VAs, exclusive ends.

## Evidence

| Payload | Caller start and call | FDE | Raw equal | Fixed equal |
|---|---|---|---:|---:|
| OutcomeArgs | 0x5300b00 at 0x5300b58 | 0x50ca770..0x50ca9cd | 556/605 | 545/545 |
| SettleQuestion2 | 0x5305450 at 0x53054a8 | 0x50c0c20..0x50c0e72 | 545/594 | 534/534 |
| Grouping | 0x5934090 at 0x5934159 | 0x50d8800..0x50d88eb | 199/235 | 195/195 |
| Grouping owned | 0x59343e0 at 0x59344f5 | 0x50d8490..0x50d87f2 | 832/866 | 822/822 |

The first two writers choose a three-entry map or array. Both call
0x57d00b0 for the index and 0x57ceba0 for the nameAndDescription pair.
The first passes SideMap to 0x52f3ba0 at 0x50ca8d2. The second passes
UnvalidatedCollection to 0x52fc050 at 0x50c0d10 for outcomeSettlements.
Both take the same finish_grow and reserve paths as the sibling writers.

The [RE-006 projection](../RE-006-i3915-grouping-encoders/) produced
868 bytes on its borrowed path. The new projection uses a fallible
writer and constructs the wire enum by matching the source variants.
The signed table at 0x91a370 gives entry offsets 28, 177, 70 and 112
in order. na, normalTpsl and positionTpsl use 0x57cf860. Arm p reads
the u32 at +4, stores it in the stack temporary with discriminant 3
and calls 0x53021f0 at 0x50d88a6. A direct copy instead emits 228
bytes. The plain borrowed Vec control produces 493, 494 and 364 bytes.

The earlier owned build gave 885 bytes. Switching the same projection
to an owned Vec serializer and the two-unit namedOutcomes build gives
866 bytes including the immediate strings. The table at 0x91a360
selects offsets 30, 308, 103 and 192. The u32 takes the unsigned
writer at 0x57cfd20 via 0x50d85b0. Its 901 bytes and all nine reserve
calls to the 142-byte 0x5963a10 helper qualify outside their fields.
These are two distinct STT_FUNCs and disjoint target FDEs.

## Implementation and comparison

[main.rs](main.rs) follows the repository's action serializer model
in outcome.rs and types.rs. [build.sh](build.sh) applies this probe and
its controls to the sibling's disposable rmp 0.8.14 and rmp-serde 1.3.0
build. [census.py](census.py) verifies STT_FUNC and FDE lengths, E8
call sites, all 51 PLT32 or PC32 fields (width four, addend -4),
literals and each table slot. The [records](census.json) and
[unlinked objects' code](bodies.bin) agree between builds. Four
qualified windows, zero raw-equal, zero unequal lengths. 2,132/2,300
bytes equal directly, 2,096/2,096 outside fields. All decoded CFI rows
agree, no LSDA. Each extent ±1 and one changed bit at every byte
are rejected. [Offline results](offline.log) include all child sizes.

In the fallible build only the Grouping newtype writer and both growth
helpers qualify. The SideMap callee has separate evidence in the sibling.
The exact collection type, five local helper mismatches, full unwind
encoding, original build and whole ELF remain open. No vtable operand
identified. No caller, twin, helper or gate credit. Next isolate the 727-byte
settlement collection writer at 0x52fc050.

## Reproduce

From repository root on Linux x86-64, Rust/Cargo 1.95.0, Python 3.12,
pyelftools and binutils 2.42. Fresh folders, locked offline dependencies,
ThinLTO, three fallible or two owned units, opt-level 3, checked overflow. No probe or target runs.

```sh
p=research/work-items/RE-005-grouping-outcomes-50d8800
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --no-show-raw-insn --start-address=0x50d8800 --stop-address=0x50d88eb artifacts/node/115/hl-node
python3 -B research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/base72 --build --control
bash "$p/build.sh" work/base72 work/plus72
python3 -B "$p/census.py" work/plus72 >work/xcheck72
diff -u "$p/offline.log" work/xcheck72
python3 -B tools/byte_window_overlaps.py
```

Use `--write` to regenerate data and `--register` to register through
register_census_delta and byte_windows_io in fp-action-wire.json. Follow
with `make catalogue` and `make verify catalogue-check`.

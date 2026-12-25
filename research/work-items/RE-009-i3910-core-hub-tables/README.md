# RE-009 #3910 · Core hub formatter and error tables

Storage, Linux x86-64 node #115. Target artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source baseline d59768ea04. Addresses are ELF virtual addresses.
Static comparisons only. No progress gate requested.

## Evidence

The [core hub](../RE-009-node115-core-hub/) constructor spans
0x4e33ef0..0x4e342a5 and is called at 0x51d04c0. We followed the
references in two independent builds into the data sections below.
Offsets here are measured from the constructor entry in decimal.

| Field | Destination | Bytes | Meaning |
| --- | --- | ---: | --- |
| +124, +183 | 0x649daa0 | 48 | String formatting writer |
| +668 | 0x9187cf | 55 | Unexpected Display error message |
| +675 | 0x649db78 | 32 | Debug for fmt::Error |
| +682 | 0x649dad0 | 24 | alloc/src/string.rs at 2916:14 |
| +712 | 0x918865 | 43 | Result unwrap failure message |
| +719 | 0x649dbd8 | 32 | Debug for anyhow::Error |

The writer has four RELATIVE slots pointing at 0x4e509a0, 0x4e185f0,
0x4e184e0 and 0x4f2cdb0. The drop symbol names rocksdb::Error in this
build. Its bytes agree with String cleanup. The write methods and
layout supply the type evidence. The zero-sized Debug object has one
method at 0x4e184c0, the pointer-sized error has two at 0x4e507a0 and
0x1457040. The Location supplies the eighth slot. The two Once tables
at 0x63fe250 and 0x6408970 are comparison controls. The writer counts
once despite both references. All six data windows are dependencies.

## Implementation and comparison

The [replay](hub.py) reads the pinned Rust probe's saved post-ThinLTO
objects, resolving method symbols locally and across units. It checks
the earlier 44 displacement destinations against the target and the
object masks against the earlier records. The 949-byte constructor
matches 778 raw bytes and all 773 outside the fields. Eleven distinct
table methods reproduce 743/820 raw and 740/740 outside 20 fields.
The [property packet](../RE-009-i3910-checkpoint-property-data/) checks
the CIEs and CFI for all twelve bodies. All twelve CFI tails match
directly. The constructor has 96 matching LSDA bytes, the methods none.
No text is registered. [windows.json](windows.json) retains raw bodies,
relocations, unwind bytes and data records. [data.bin](data.bin) holds
234 bytes from object sections, 170 outside the eight dynamic slots.
Each byte flip, truncated window, missing and shifted slot is rejected.

The +726 Location differs. The probe passes probe.rs 74:24 while the
captured image names db/src/db_hub.rs 25:38. The replay requires this
negative result and excludes that record. Address assignments use the
prior target bindings. This does not recover whole-program placement,
the indirect runtime recipients or the complete storage denominator.

Main registered 2 of these 6 intervals first (storage relro, literal, dependency and diagnostic shards).
The replay still checks them. The shard holds the other 4 windows, 162 bytes.

## Reproduce

Linux x86-64, Python 3.12.3, rustc and Cargo 1.95.0. The locked core-hub
graph uses ThinLTO and overflow checks. Its wrapper sets likely branch
weight 1024 on hub_handles. See the earlier 953-byte default-weight
control. [build.sh](build.sh) disables the final link and gives RocksDB
and Snappy the build directory as a library search path to skip native
compilation. No probe or captured binary runs.

    set -eu
    p=research/work-items/RE-009-i3910-core-hub-tables
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    for i in a b; do
        bash "$p/build.sh" work/hub151$i
        python3 -B "$p/hub.py" work/hub151$i >work/hub-control151$i.log
        cmp "$p/offline.log" work/hub-control151$i.log
    done

Regenerate the storage data shard with python3 -B "$p/hub.py"
work/hub151a --register and make catalogue. Next reconcile the collector
and Arc cleanup differences in the original core-hub build.

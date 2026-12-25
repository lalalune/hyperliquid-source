# RE-009 #3910 · Descriptor destruction when family names fail

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7f21f18d2f99514a8d8d5c84635931ecb883bada. Independent MIT change
in src/node115-owned-db-open/family.rs. Existing manifest and lockfile.

## Evidence

Change types: non-ui

Proof of change: On the base an interior NUL unwound through map_families
before the manual release loop. All 118 cases missed native option
destruction. A scoped Rust guard now consumes every descriptor on return
or unwind, releasing the name, native option and retained fields in order.
Borrowed map_families alone continues to leave ownership with its caller.

The [inner name collector](../family-names/README.md) releases its
completed prefix. The outer caller still owns the entire descriptor
vector. In the linked ELF FDE 0x3d5ed10..0x3d6032d, call 0x3d5f21d
to 0x3dd6870 falls in LSDA row 0x3060c2 (0x3d5f215..0x3d5f222,
action zero). The landing pad at 0x3d5fff7 jumps via 0x3d6024c to
0x3d602c9. The call at 0x3d602ce passes rsp+32 to 0x3d5bb40.
This loop uses the vector length at +16 and advances forward by 64.
It conditionally frees a name (+40 capacity, +48 pointer), passes
+32 to slot 0x64e4fb8 resolving to 0x5d35930, then calls 0x3d92480.
This is the options destructor identified in [open-result](../open-result/README.md).
The cleared r13b skips the second descriptor drop after the separate
32-byte retained vector loop at 0x3d5b7d0. See offline.log for FDE
hashes, selected raw instructions, exception record and mutation results.

Test results: before.log shows 118 failures. At opt-level 0 and 3 the
same probe passes 118/118. Each of 1, 2, 7, 16 and 33 names takes its
turn containing NUL, with an explicit or synthesized default at the end.
The probe checks no named open, exact release sequence including suffix
and default, Arc counts at each callback and after unwind. Five altered
branches or displacements rejected. All 13 prior packet replays identical,
18 Cargo tests and 15 Python tests passed.

Runtime logs: before.log, offline.log and tests.log. Only reconstructed
Rust ran on synthetic input. No captured execution or actual database.

## Reproduce

From repository root with work/index/node-115-fde.tsv, Python 3.12.3,
Capstone 5.0.7, binutils 2.42 and rustc 1.95.0 on Linux x86-64.
Run the first compile and probe on the base with the new probe file
available. Expected base exit is 101. Run the rest on the change.

```sh
d=research/work-items/RE-009-node115-owned-db-open-budget
p=$d/descriptor-unwind
s=src/node115-owned-db-open
mkdir -p work/m-storage
rustc --edition 2021 --crate-type lib --crate-name db "$s/lib.rs" -o work/m-storage/libdb.rlib
rustc --edition 2021 "$p/probe.rs" --extern db=work/m-storage/libdb.rlib -o work/m-storage/probe
work/m-storage/probe
echo "exit=$?"

set -eo pipefail
python3 "$p/replay.py" | diff - "$p/offline.log"
for i in shared-close bulk-ownership iterator-release descriptor-collector default-insertion family-names family-call family-map open-result open-retention cache-control evm-unwind retained-options; do
  log=offline
  if [[ $i == retained-options ]]; then log=comparison; fi
  python3 "$d/$i/replay.py" | diff - "$d/$i/$log.log"
done
CARGO_TARGET_DIR=work/m-storage/target cargo test --offline --locked --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_owned_db_open_budget_115.py
```

## Limitations

The callbacks stand in for non-unwinding native destructors. No claim
about native failure injection, allocator behavior, panic ABI, copied
code, relocation masks or new compiled windows. No gate requested.
Next check ownership before the descriptor vector reaches name conversion,
especially failure while constructing default options.

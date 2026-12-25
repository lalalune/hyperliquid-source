# RE-009 #3910 · Failed default options creation

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2fbe341173b161355d9992ac3e058aefd1ae8ff1. Independent MIT Rust
in src/node115-owned-db-open/family.rs with existing Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: At ELF VA 0x3d5f151 the default constructor via
0x64e6c58 (0x5d35660) returns zero on this edge. The jump at
0x3d5f15a targets 0x3d5fe7e. In FDE 0x3d5ed10..0x3d6032d the panic
call at 0x3d5fe91 belongs to LSDA row 0x30612d, action zero, landing
0x3d60239. This frees the seven-byte temporary via 0x64df4a0 then
joins the descriptor-unwind packet's verified forward loop at 0x3d602c9.
The descriptor drop at 0x3d602ce precedes retained drop at 0x3d60308.
Zeroing r13d suppresses a second drop. The new shared guard preserves
the original options throughout their respective native destructors.
prepare uses owning values. prepare_with_cleanup accepts a destructor
for raw words and disarms it when the vector transfers successfully.

Test results: The base dropped retained copies and the current record
too early in 192/192 traces. For n original records each sharing w
references the native destructor at zero-based i must observe one
external owner plus w times (base + base copy + n copies + n-i originals).
probe.rs uses n=1..64 and w=1..3 including aliases and names with NUL.
Both builds match all 192. words.rs checks 128 raw option sequences,
including transfer into open_database and native error. Seven corrupt
instructions rejected. See tests.log for existing regressions.

Runtime logs: before.log, offline.log, tests.log. Static target inspection
and synthetic Rust only. No native execution, panic ABI, allocation
identity, byte masks, new window or acceptance gate claimed. Next trace
the earlier path and directory errors where ownership is still separate.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5.0.7, GNU binutils 2.42, rustc
1.95.0. From root with work/index, run the first three commands after
the variable definitions against base sources with this probe available.
Base exit 101 expected. Run remaining checks on changed sources.

```sh
d=research/work-items/RE-009-node115-owned-db-open-budget
s=src/node115-owned-db-open
p=$d/default-unwind
w=work/m-storage
mkdir -p "$w"
rustc --edition 2021 --crate-type lib --crate-name db "$s/lib.rs" -o "$w/libdb.rlib"
rustc --edition 2021 "$p/probe.rs" --extern db="$w/libdb.rlib" -o "$w/defaultprobe"
"$w/defaultprobe"; echo exit=$?
set -eo pipefail
python3 "$p/replay.py" | diff - "$p/offline.log"
CARGO_TARGET_DIR=work/m-storage/target cargo test --offline --locked --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_owned_db_open_budget_115.py
for i in descriptor-unwind shared-close bulk-ownership iterator-release descriptor-collector default-insertion family-names family-call family-map open-result open-retention cache-control evm-unwind retained-options; do
  log=offline
  if [[ $i == retained-options ]]; then log=comparison; fi
  python3 "$d/$i/replay.py" | diff - "$d/$i/$log.log"
done
```

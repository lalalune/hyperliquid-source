#!/usr/bin/env bash
# Reproduce offline.log from the repository root (build output goes to ./work and is deleted at the end).
set -u
log=research/work-items/RE-001-node115-rust-core-p02-stage-set-debug/offline.log
: > "$log"
echo '+ rustc +1.95.0 -vV' >> "$log"
( rustc +1.95.0 -vV ) >> "$log" 2>&1; echo "[exit $?]" >> "$log"
echo '+ sha256sum artifacts/node/115/hl-node' >> "$log"
( sha256sum artifacts/node/115/hl-node ) >> "$log" 2>&1; echo "[exit $?]" >> "$log"
echo '+ bash research/work-items/RE-001-node115-rust-core-p02-stage-set-debug/build.sh work/p02-ssd-a' >> "$log"
( bash research/work-items/RE-001-node115-rust-core-p02-stage-set-debug/build.sh work/p02-ssd-a ) >> "$log" 2>&1; echo "[exit $?]" >> "$log"
echo '+ bash research/work-items/RE-001-node115-rust-core-p02-stage-set-debug/build.sh work/p02-ssd-b' >> "$log"
( bash research/work-items/RE-001-node115-rust-core-p02-stage-set-debug/build.sh work/p02-ssd-b ) >> "$log" 2>&1; echo "[exit $?]" >> "$log"
echo '+ python3 research/work-items/RE-001-node115-rust-core-p02-stage-set-debug/census.py --write work/p02-ssd-a work/p02-ssd-b' >> "$log"
( python3 research/work-items/RE-001-node115-rust-core-p02-stage-set-debug/census.py --write work/p02-ssd-a work/p02-ssd-b ) >> "$log" 2>&1; echo "[exit $?]" >> "$log"
echo '+ for n in 4 16; do echo cgu$n; nm -S --size-sort -C work/p02-ssd-a/cgu$n/release/stage_set_debug_probe | grep -E "<&T as core::fmt::Debug>::fmt|DebugSet::entries"; done' >> "$log"
( for n in 4 16; do echo cgu$n; nm -S --size-sort -C work/p02-ssd-a/cgu$n/release/stage_set_debug_probe | grep -E "<&T as core::fmt::Debug>::fmt|DebugSet::entries"; done ) >> "$log" 2>&1; echo "[exit $?]" >> "$log"
echo '+ objdump -d --no-show-raw-insn -M intel --start-address=0x25ffd10 --stop-address=0x25ffd51 artifacts/node/115/hl-node | grep -E "lea|call" | cut -c1-90' >> "$log"
( objdump -d --no-show-raw-insn -M intel --start-address=0x25ffd10 --stop-address=0x25ffd51 artifacts/node/115/hl-node | grep -E "lea|call" | cut -c1-90 ) >> "$log" 2>&1; echo "[exit $?]" >> "$log"
echo '+ objdump -d --no-show-raw-insn -M intel --start-address=0x22f52b0 --stop-address=0x22f5553 artifacts/node/115/hl-node | grep -cE "call +25f8d80"' >> "$log"
( objdump -d --no-show-raw-insn -M intel --start-address=0x22f52b0 --stop-address=0x22f5553 artifacts/node/115/hl-node | grep -cE "call +25f8d80" ) >> "$log" 2>&1; echo "[exit $?]" >> "$log"
echo '+ rm -rf work/p02-ssd-a work/p02-ssd-b' >> "$log"
( rm -rf work/p02-ssd-a work/p02-ssd-b ) >> "$log" 2>&1; echo "[exit $?]" >> "$log"

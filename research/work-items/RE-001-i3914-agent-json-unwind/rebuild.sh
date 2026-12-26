#!/bin/bash
# Same Linux probe and replay decisions as the JSON reader and jump-table packets.
set -eu
here=$(dirname "$0")
base=research/work-items
label=${1:?fresh name under work/}
root=work/$label
test ! -e "$root"
for step in agent-seq-180fd00 agent-pending-3029af0 json-agent-1ed1180; do
    bash "$base/RE-001-$step/build.sh" "$label"
done
# Use the host LLVM disassembler and binutils' hash-free Rust demangler.
# The original replay script expects llvm-tools and rustfilt in the toolchain.
jump=$base/RE-001-i3914-l1-shared-jump-table-data
sed -e "s|\['rustfilt'\]|['c++filt','-s','rust','-i']|" \
    -e "s|^D=B.replace.*|D='llvm-dis'|" "$jump/replay_names.py" >"$root/replay_names.py"
python3 "$root/replay_names.py" "$base/RE-001-json-agent-1ed1180/inline.txt" \
    "$root/inline.local.txt" "$root/trialselc"
for build in reader1 reader2; do
    sed -e '/^python3 .*replay_names.py/d' -e "s|^dir=\$root/trialsel_local|dir=\$root/$build|" \
        "$jump/trialsel_local.sh" >"$root/$build.sh"
    bash "$root/$build.sh" "$label"
done
python3 -B "$here/verify.py" --builds "$root/reader1" "$root/reader2"

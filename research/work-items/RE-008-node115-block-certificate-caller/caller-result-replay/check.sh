set -eu
d=$(dirname "$0")
mkdir -p work
python3 -B "$d/paths.py"
bash "$d/../digest-handoff/check.sh" >work/i3926-join-recheck
grep -E '^rustc |^host:|^LLVM|^9 independent|^test result|hl-node$' work/i3926-join-recheck

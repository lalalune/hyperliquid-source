set -euo pipefail
p=research/work-items/RE-012-node115-i3911-b
mkdir -p work/i3911-b
rustc +1.95.0 "$p/reference.rs" -o work/i3911-b/ref
work/i3911-b/ref | python3 -B "$p/replay.py" | tee work/i3911-b/result
diff -u "$p/result.log" work/i3911-b/result

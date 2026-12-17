set -eu
cd "$(dirname "$0")"
T=../../../../work/exchange115/extractif-probe
RUSTFLAGS="-C symbol-mangling-version=v0" cargo +1.95.0 build --release -q --target-dir "$T"
SO="$T/release/libextractif_probe.so"
nm -S "$SO" | grep ExtractIf | grep -v -E " (00000000000002cd|000000000000017b|00000000000002c6|000000000000018b) " | while read a s t n; do
  f=$(echo "$n" | rustfilt | grep -o -E "prune_[a-z]" | head -1)
  out=$(python3 xdiff.py "$SO" 0x$a 0x$s 0x239afd0 843)
  insn=$(echo "$out" | head -1)
  nd=$(echo "$out" | grep -v "^ " | grep -v -E "^[-+](j[a-z]*|call) " | grep -c "^[-+][^-+]" || true)
  leas=$(objdump -d -M intel --start-address=0x$a --stop-address=$((0x$a+0x$s)) "$SO" | grep -c "lea .*rip" || true)
  echo "$f size=$((0x$s)) insn(probe,target)=$insn nonbranch_diff_lines=$nd rip_leas=$leas"
done | sort

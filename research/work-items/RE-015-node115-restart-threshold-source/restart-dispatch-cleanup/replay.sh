set -euo pipefail
p=$(dirname "$0")
w=work/i3927dec/cleanup-build
b=artifacts/node/115/hl-node
c=src/node115-restart-delay
mkdir -p "$w"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$c"/{comparison/task.rs,src/child.rs} "$p"/{cleanup.rs,replay.sh,check.py}
uname -sm
rustc -Vv
python3 -V
objdump --version | head -1
readelf -wf "$b" | grep -A7 '^0039672c '
readelf -wf "$b" | grep -A1 -E '^(004cf778|004dbba8|0072d774|0072da80) '
readelf -Wr "$b" | grep -E '^000000000(64df4a0|64ee178) ' | tee "$w/refs"
grep -E '64df4a0 .*RELATIVE +635de30$' "$w/refs"
grep -E '64ee178 .*JUMP_SLOT .*_Unwind_Resume@' "$w/refs"
for pair in '2ab0780 2ab0851' '5cf33b0 5cf347e' '2b3cc08 2b3cc31' '2b3cc58 2b3cc82' '5cf5464 5cf5471' '63f0a50 63f0a56' '5cf5564 5cf5569' '5cf55ac 5cf55cb'; do
 set -- $pair
 objdump -wd -Mintel --start-address=0x"$1" --stop-address=0x"$2" "$b"
done
for mode in value place; do
 for run in a b; do
  dir=$w/$mode/$run
  mkdir -p "$dir"
  rustc --edition 2024 -O -Clto=thin -Ccodegen-units=16 -Coverflow-checks=yes --cfg "$mode" --emit=obj --out-dir "$dir" "$p/cleanup.rs"
  files=("$dir"/cleanup.cleanup.*-cgu.0.rcgu.o)
  test "${#files[@]}" = 1
  o=${files[0]}
  pat=mem4drop
  if test "$mode" = place; then pat=drop_in_place.*Error; fi
  objdump -h "$o" | grep -E 'text.*(mem4drop|drop_in_place.*Error)'
  sec=$(objdump -h "$o" | awk -v pat="$pat" '/\.text\./ && $2 ~ pat {print $2}')
  objcopy -O binary -j "$sec" "$o" "$dir/code"
  objcopy -O binary -j ".gcc_except_table.${sec#.text.}" "$o" "$dir/lsda"
  objdump -r -j "$sec" "$o" | awk '/R_X86_64/{print $1,$2,$3}' > "$dir/rel"
  sha256sum "$dir"/{code,lsda,rel}
 done
 for f in code lsda rel; do cmp "$w/$mode/a/$f" "$w/$mode/b/$f"; done
done
python3 "$p/check.py" "$b" "$w"

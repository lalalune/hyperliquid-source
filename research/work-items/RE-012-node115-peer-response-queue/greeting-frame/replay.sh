set -euo pipefail
p=research/work-items/RE-012-node115-peer-response-queue
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for item in initial-link first-connect connect-ownership registration-resume socket-completion greeting-send; do
  echo "$item"
  args=()
  script=$p/$item/check.py
  if [ "$item" = initial-link ]; then args=(work/init3927a work/init3927b); fi
  if [ "$item" = greeting-send ]; then
    ln -s "$PWD/$p/draw" "$tmp/draw"
    mkdir "$tmp/$item"
    cp "$script" "$p/$item/probe.rs" "$tmp/$item/"
    script=$tmp/$item/check.py
    args=(--save)
  fi
  python3 -B "$script" "${args[@]}" | sed 's/ *$//' > "$tmp/log"
  diff -U0 "$p/$item/offline.log" "$tmp/log" > "$tmp/diff" || test $? = 1
  tail -n+3 "$tmp/diff"
done
cmp "$p/greeting-send/compiler.hex" "$tmp/greeting-send/compiler.hex"
echo 'identical encoder section'

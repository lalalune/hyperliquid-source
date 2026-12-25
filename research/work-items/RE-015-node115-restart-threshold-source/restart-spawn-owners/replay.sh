set -euo pipefail
p=$(dirname "$0")
b=artifacts/node/115/hl-node
c=src/node115-restart-delay
w=work/i3927dec/prepare
mkdir -p "$w"
echo "RE-012 #3927 Linux #115 bash $p/replay.sh"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$c"/{Cargo.toml,Cargo.lock,src/*.rs} "$p"/{trace.rs,replay.sh,check.py}
uname -sm
rustc -Vv
cargo -V
python3 -V
objdump --version | head -1
readelf -wF "$b" | grep -E 'pc=0*(2b3c9d0|2ac0140|5cf2b50)'
readelf -Wr "$b" | grep -E '^000000000(64e0848|64e16c0|64df508|64e7718) ' | tee "$w/slots"
for r in '2b3c9d0 2b3cb70' '2ac01a2 2ac01c1'; do
  set -- $r
  objdump -wd -Mintel --start-address=0x"$1" --stop-address=0x"$2" "$b"
done
for profile in dev release; do
  echo "$profile"
  flags=()
  if test "$profile" = release; then flags=(-O); fi
  cargo test -q --offline --locked --manifest-path "$c/Cargo.toml" --profile "$profile"
  cargo build -q --offline --locked --manifest-path "$c/Cargo.toml" --profile "$profile" --target-dir "$w/build"
  dir=$w/build/${profile/dev/debug}
  rustc --edition 2024 "${flags[@]}" "$p/trace.rs" --extern node115_restart_delay="$dir/libnode115_restart_delay.rlib" -L dependency="$dir/deps" -o "$w/$profile"
  "$w/$profile" >"$w/$profile.log"
  sha256sum "$w/$profile.log"
done
cmp "$w/dev.log" "$w/release.log"
cat "$w/dev.log"
python3 "$p/check.py" "$b" "$w"

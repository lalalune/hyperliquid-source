set -e
export PYTHONPATH=work/i39libs
c=src/node115-billion-remainder
d=research/work-items/RE-001-node115-part-foundation-30-proof
p=$d/$1
rustc +1.95.0 -V
python3 --version
sha256sum artifacts/node/115/hl-node $c/lib.rs
cargo +1.95.0 fmt --manifest-path $c/Cargo.toml -- --check
cargo +1.95.0 clippy --locked --offline --manifest-path $c/Cargo.toml --all-targets -- -D warnings
cargo +1.95.0 test --locked --offline --manifest-path $c/Cargo.toml -- --test-threads=1
python3 -B -m unittest tests.test_node115_billion_remainder
python3 -B $d/verify.py >work/3906base
diff $d/offline.log work/3906base
for i in elapsed-counter stored-wake interval-pair; do
  if test $i != "$1"; then
    python3 -B $d/$i/replay.py >work/3906$i
    diff $d/$i/offline.log work/3906$i
  fi
done
python3 -B $p/replay.py >work/3906new
diff $p/offline.log work/3906new
echo 'all replays identical'

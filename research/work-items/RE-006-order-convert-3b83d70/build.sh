set -eu
q=work/i74/model/wires
mkdir -p work/i74/model
test ! -e "$q"
cp -R research/work-items/RE-008-fam-a-order-decoders/wires "$q"
python3 - "$q/src/types.rs" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
source = path.read_text()
decode = Path('src/node115-alt-trading-action-deserialize/src/decode.rs').read_text()
start = decode.index('pub fn scaled(')
helper = decode[start:decode.index('\n}', start)+2]
before = 'std::hint::black_box(&s).parse()'
assert source.count(before) == 1
path.write_text(source.replace(before, 'scaled(&s)') + '\n' + helper + '\n')
PY
for i in a b; do
  d="$PWD/work/book-$i"
  jem=("$d"/allocator/x86_64-unknown-linux-gnu/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a)
  test "${#jem[@]}" = 1
  CARGO_TARGET_DIR="$PWD/work/i74/scaled-$i" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
    cargo +1.95.0 rustc --bin deps_content_bin --manifest-path "$q/Cargo.toml" \
    --release --locked --offline -j 5 --target x86_64-unknown-linux-gnu -- \
    -Clink-arg="${jem[0]}" -Clink-arg="$d/clock.o"
done

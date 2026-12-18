#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-range-builder-2da7d40
range=research/work-items/RE-001-foundation-spot-range
stage=research/work-items/RE-001-foundation-map-json/stage.py
rustc +1.95.0 -vV
cargo +1.95.0 -V
python3 -c 'import elftools,platform; print(platform.python_version(), "pyelftools", elftools.__version__)'
sha256sum "$range"/{build.sh,src/lib.rs,src/main.rs} "$stage"
root=${1:-$(mktemp -d work/range-builder.XXXXXX)}
if [ "$#" = 0 ]; then
    python3 -B "$stage" "$root/model" >&2
    CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
      cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
      --manifest-path "$root/model/Cargo.toml" --target-dir "$root/deps" >&2
fi
for n in a b; do
    if [ "$#" = 0 ]; then
        bash "$range/build.sh" "$root/$n" "$root/deps" 4 >&2
        bash "$range/build.sh" "$root/${n}10" "$root/deps" 10 >&2
    fi
    python3 -B "$p/ranges.py" "$root/$n" >"$root/$n.log"
done
cmp "$root/a.log" "$root/b.log"
cat "$root/a.log"
echo 'Two builds agree.'
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify

rustc --edition=2021 --crate-name num_traits --crate-type rlib -O --cfg 'feature="std"' -o "$tmp/libnum_traits.rlib" src/node-runtime/vendor/num-traits-0.2.19/src/lib.rs
rustc --edition=2021 --crate-name chrono --crate-type rlib -O -C overflow-checks=yes --extern num_traits="$tmp/libnum_traits.rlib" -o "$tmp/libchrono.rlib" src/node115-base/vendor/chrono-0.4.38/src/lib.rs

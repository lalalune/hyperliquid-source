#!/bin/bash
set -eu
p=research/work-items/RE-010-node115-reassess-rows
src=research/work-items/RE-010-i3919-exchange-l1map-from-rows/probe/base/src/lib.rs
mkdir -p work/reassess-tests
sed -n '/^pub mod l1x/,$p' "$src" >work/reassess-tests/lib.rs
rustc +1.95.0 --edition=2024 --crate-name base --crate-type lib work/reassess-tests/lib.rs -o work/reassess-tests/libbase.rlib
rustc +1.95.0 --edition=2024 --test "$p/cases.rs" --extern base=work/reassess-tests/libbase.rlib -o work/reassess-tests/cases
work/reassess-tests/cases

#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-l1map-asset-rows
src=research/work-items/RE-010-i3919-exchange-l1map-from-rows/probe/base/src/lib.rs
mkdir -p work/asset-row-tests
sed -n '/^pub mod l1x/,$p' "$src" >work/asset-row-tests/lib.rs
rustc +1.95.0 --edition=2024 --crate-name base --crate-type lib work/asset-row-tests/lib.rs -o work/asset-row-tests/libbase.rlib
rustc +1.95.0 --edition=2024 --test "$p/cases.rs" --extern base=work/asset-row-tests/libbase.rlib -o work/asset-row-tests/cases
work/asset-row-tests/cases

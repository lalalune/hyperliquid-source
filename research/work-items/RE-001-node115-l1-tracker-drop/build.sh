#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-001-node115-l1-fee-tracker
units=${1:-16}
case $units in 8|16) ;; *) exit 2 ;; esac
# Use its tracker model and retain one iterator method in the harness.
sed -e "s/CODEGEN_UNITS=16/CODEGEN_UNITS=$units/;s/codegen-units=16/codegen-units=$units/" \
    -e 's/out=work\/l1-fee-\$model/out=work\/l1-tracker-drop-'"$units"'/' \
    -e '/^    cd "\$root\/harness"/a\    sed -i "/^pub fn exercise_all/a\\    std::hint::black_box(<std::collections::btree_map::IntoIter<Token, Wei> as Iterator>::next as *const ());" l/src/lib.rs' \
    "$p/build.sh" | bash -s tracker

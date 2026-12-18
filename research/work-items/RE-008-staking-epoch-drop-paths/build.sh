#!/bin/bash
set -euo pipefail
# Keep the locked state harness and vary the partition count and retained walks.
parent=research/work-items/RE-008-staking-cstaking-json-map/build.sh
units=${UNITS:-9}
[[ $units == 9 || $units == 11 ]]
grep -q 'alt_state_decode.codegen-units=4' "$parent"
adapt_harness() {
    if [[ ${PROPOSALS:-0} == 1 ]]; then
        awk '{print} /walk::<Round, std::collections::BTreeSet<CSigner>>/ {
            sub(/Round, std::collections::BTreeSet<CSigner>/, "Hash32, Proposal")
            print
        }' "$parent"
    else
        cat "$parent"
    fi
}
adapt_harness | sed "s/codegen-units=4/codegen-units=$units/;s/-j1 /-j2 /" | bash -s -- "$@"

set -eo pipefail
base=4cb6738905798c23972d4ff3976d5becea4ec1fa
p=research/work-items/RE-012-i3921-info-api-reference-placements/position-miss-flags
tmp=$(mktemp -d work/cache.XXXXXX)
git archive "$base" src/info-api/src/position.rs src/info-api/src/position src/node115-risk-candidate-scan | tar -x -C "$tmp"
cp "$p/check.rs" "$tmp/src/info-api/src/main.rs"
(
 cd "$tmp"
 rustc --edition=2021 --crate-type=rlib --crate-name=node115_risk_candidate_scan src/node115-risk-candidate-scan/lib.rs
 if rustc --edition=2021 -Awarnings src/info-api/src/main.rs --extern node115_risk_candidate_scan=libnode115_risk_candidate_scan.rlib 2>error; then exit 1; fi
 grep -F 'no method named `project_group_value`' error
)
